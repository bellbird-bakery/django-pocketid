"""Applying what Pocket ID pushes over SCIM to logins and groups.

The rules, each from what Pocket ID actually sends (see README.md):

- A login is found by its Pocket ID link (SocialAccount uid = externalId).
  An unlinked login with the same username is adopted once, unless it is a
  superuser or staff (``is_staff``) login, which is never taken over by name.
  Otherwise a login is created, with no usable password.
- Pocket ID decides username, names, email and ``active``. It never touches
  ``is_superuser`` or ``is_staff``.
- ``active: false`` and a DELETE deactivate the login; nothing deletes one.
  A DELETE also drops the SCIM record and group memberships but keeps the
  SocialAccount, so the same person added back gets the same login.
- Each group PUT carries the group's whole member list. A login's role is
  worked out from every group it is in after each change, and is left as it
  is when it is in no mapped group: during a move Pocket ID may update the
  old group before the new one.
- A member the app does not know is skipped and logged rather than failing
  the group, which would leave every role in it stale until fixed.
"""

import logging

from allauth.socialaccount.models import SocialAccount
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import transaction

from .. import links
from ..conf import PROVIDER_ID
from ..models import ScimGroup, ScimUser

logger = logging.getLogger("pocketid.scim")


class ScimError(Exception):
    """Refused, with the HTTP status and SCIM ``scimType`` to answer with."""

    def __init__(self, status: int, detail: str, scim_type: str | None = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type


def config() -> dict | None:
    return getattr(settings, "POCKETID_SCIM", None)


# --- Reading what Pocket ID sent ---------------------------------------------


def _str(body: dict, key: str, *, required: bool = False) -> str:
    value = body.get(key)
    if value is None:
        if required:
            raise ScimError(400, f"{key} is required.", "invalidValue")
        return ""
    if not isinstance(value, str):
        raise ScimError(400, f"{key} must be a string.", "invalidValue")
    return value.strip()


def _user_fields(body: dict) -> dict:
    name = body.get("name") or {}
    if not isinstance(name, dict):
        raise ScimError(400, "name must be an object.", "invalidValue")
    emails = body.get("emails") or []
    if not isinstance(emails, list):
        raise ScimError(400, "emails must be a list.", "invalidValue")
    email = next(
        (e.get("value", "") for e in emails if isinstance(e, dict) and e.get("primary")), ""
    )
    if not email and emails and isinstance(emails[0], dict):
        email = emails[0].get("value", "")
    active = body.get("active", True)
    if not isinstance(active, bool):
        raise ScimError(400, "active must be true or false.", "invalidValue")
    return {
        "external_id": _str(body, "externalId", required=True),
        "username": _str(body, "userName", required=True),
        "first_name": (name.get("givenName") or "").strip(),
        "last_name": (name.get("familyName") or "").strip(),
        "display_name": _str(body, "displayName"),
        "email": (email or "").strip(),
        "active": active,
    }


def _check_username(username: str):
    User = get_user_model()
    field = User._meta.get_field(User.USERNAME_FIELD)
    try:
        field.clean(username, None)
    except ValidationError as exc:
        message = "; ".join(exc.messages)
        raise ScimError(
            400, f"userName {username!r} is not valid here: {message}", "invalidValue"
        ) from None


# --- Logins --------------------------------------------------------------------


def _find_login(external_id: str, username: str):
    """The login Pocket ID's user is: linked, adopted by username, or new."""
    User = get_user_model()
    account = (
        SocialAccount.objects.select_related("user")
        .filter(provider=PROVIDER_ID, uid=external_id)
        .first()
    )
    if account is not None:
        return account.user, "linked"
    candidate = User.objects.filter(**{f"{User.USERNAME_FIELD}__iexact": username}).first()
    if candidate is None:
        user = User(**{User.USERNAME_FIELD: username})
        user.set_unusable_password()
        return user, "created"
    if links.linked_uid(candidate):
        raise ScimError(
            409,
            f"A login named {username!r} is linked to another Pocket ID user.",
            "uniqueness",
        )
    if candidate.is_superuser or candidate.is_staff:
        raise ScimError(
            409,
            f"The login {username!r} is a staff or superuser login and is never taken over "
            "by username: link it to this Pocket ID user in the user admin first.",
            "uniqueness",
        )
    return candidate, "adopted"


def _apply_fields(user, fields: dict):
    User = get_user_model()
    taken = (
        User.objects.filter(**{f"{User.USERNAME_FIELD}__iexact": fields["username"]})
        .exclude(pk=user.pk)
        .exists()
    )
    if taken:
        raise ScimError(409, f"Another login is named {fields['username']!r}.", "uniqueness")
    _check_username(fields["username"])
    setattr(user, User.USERNAME_FIELD, fields["username"])
    for name in ("first_name", "last_name", "email"):
        if _has_field(User, name):
            setattr(user, name, fields[name][: User._meta.get_field(name).max_length])
    user.is_active = fields["active"]


def _has_field(model, name: str) -> bool:
    try:
        model._meta.get_field(name)
    except Exception:
        return False
    return True


@transaction.atomic
def create_user(body: dict) -> ScimUser:
    fields = _user_fields(body)
    if ScimUser.objects.filter(external_id=fields["external_id"]).exists():
        raise ScimError(409, "This Pocket ID user is already provisioned.", "uniqueness")
    user, how = _find_login(fields["external_id"], fields["username"])
    _apply_fields(user, fields)
    user.save()
    if not links.linked_uid(user):
        links.set_link(user, fields["external_id"])
    scim_user, _ = ScimUser.objects.update_or_create(
        user=user,
        defaults={"external_id": fields["external_id"], "display_name": fields["display_name"]},
    )
    log = logger.warning if how == "adopted" else logger.info
    log(
        "SCIM %s login %s for Pocket ID user %s (active=%s)",
        how,
        user.get_username(),
        fields["external_id"],
        user.is_active,
    )
    apply_role(user)
    return scim_user


@transaction.atomic
def update_user(scim_user: ScimUser, body: dict) -> ScimUser:
    fields = _user_fields(body)
    if fields["external_id"] != scim_user.external_id:
        raise ScimError(400, "externalId cannot change.", "mutability")
    user = get_user_model().objects.select_for_update().get(pk=scim_user.user_id)
    was_active = user.is_active
    _apply_fields(user, fields)
    user.save()
    scim_user.display_name = fields["display_name"]
    scim_user.save()
    if was_active != user.is_active:
        logger.info(
            "SCIM %s login %s",
            "reactivated" if user.is_active else "deactivated",
            user.get_username(),
        )
    return scim_user


@transaction.atomic
def delete_user(scim_user: ScimUser) -> None:
    user = get_user_model().objects.select_for_update().get(pk=scim_user.user_id)
    user.is_active = False
    user.save(update_fields=["is_active"])
    user.pocketid_scim_groups.clear()
    scim_user.delete()
    logger.info("SCIM removed login %s: deactivated, link kept", user.get_username())


# --- Groups and roles ------------------------------------------------------------


def _member_ids(body: dict, group_name: str) -> list[int]:
    members = body.get("members") or []
    if not isinstance(members, list):
        raise ScimError(400, "members must be a list.", "invalidValue")
    wanted = []
    for member in members:
        value = member.get("value") if isinstance(member, dict) else None
        if isinstance(value, str) and value.isdigit():
            wanted.append(int(value))
        else:
            logger.warning("SCIM group %s: skipped a member with id %r", group_name, value)
    known = set(ScimUser.objects.filter(user_id__in=wanted).values_list("user_id", flat=True))
    for missing in sorted(set(wanted) - known):
        logger.warning("SCIM group %s: skipped unknown member %s", group_name, missing)
    return [pk for pk in wanted if pk in known]


def _group_fields(body: dict) -> dict:
    return {
        "external_id": _str(body, "externalId", required=True),
        "display_name": _str(body, "displayName", required=True),
    }


def _apply_roles(user_ids) -> None:
    User = get_user_model()
    for user in User.objects.filter(pk__in=set(user_ids)):
        apply_role(user)


def apply_role(user) -> None:
    """Give a login the role of the first mapped group it is in, if any."""
    cfg = config()
    if not cfg or not cfg["role_field"]:
        return
    field = cfg["role_field"]
    in_groups = set(user.pocketid_scim_groups.values_list("external_id", flat=True))
    for group_id, role in cfg["role_groups"]:
        if group_id in in_groups:
            if getattr(user, field) != role:
                logger.info(
                    "SCIM role of %s: %s -> %s", user.get_username(), getattr(user, field), role
                )
                setattr(user, field, role)
                user.save(update_fields=[field])
            return


@transaction.atomic
def create_group(body: dict) -> ScimGroup:
    fields = _group_fields(body)
    if ScimGroup.objects.filter(external_id=fields["external_id"]).exists():
        raise ScimError(409, "This Pocket ID group is already provisioned.", "uniqueness")
    group = ScimGroup.objects.create(**fields)
    members = _member_ids(body, group.display_name)
    group.members.set(members)
    _apply_roles(members)
    return group


@transaction.atomic
def update_group(group: ScimGroup, body: dict) -> ScimGroup:
    fields = _group_fields(body)
    if fields["external_id"] != group.external_id:
        raise ScimError(400, "externalId cannot change.", "mutability")
    group = ScimGroup.objects.select_for_update().get(pk=group.pk)
    before = set(group.members.values_list("pk", flat=True))
    group.display_name = fields["display_name"]
    group.save()
    members = _member_ids(body, group.display_name)
    group.members.set(members)
    _apply_roles(before | set(members))
    return group


@transaction.atomic
def delete_group(group: ScimGroup) -> None:
    members = list(group.members.values_list("pk", flat=True))
    group.delete()
    _apply_roles(members)
