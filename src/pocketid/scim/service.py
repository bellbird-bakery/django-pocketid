"""Applying what Pocket ID pushes over SCIM to logins and groups.

The rules, each from what Pocket ID actually sends (see README.md):

- A login is found by its Pocket ID link (SocialAccount uid = externalId).
  An unlinked login with the same username is adopted once, unless the app
  turned adoption off (``adopt_by_username=False``), and only an ordinary
  one: active, not ``is_staff`` or ``is_superuser``, and holding the
  role field's default. Anything else is refused (409) until an admin links
  it by hand, so a leaver's or an Admin's login is never handed to whoever
  Pocket ID next names the same. Otherwise a login is created, with no
  usable password.
- Pocket ID decides username, names, email and ``active``, and values that
  do not fit are refused rather than cut short (a shortened value would
  differ from Pocket ID's on every sync and be sent again forever). It never
  touches ``is_superuser`` or ``is_staff``.
- ``active: false`` and a DELETE deactivate the login; nothing deletes one.
  A DELETE also drops the SCIM record and group memberships but keeps the
  SocialAccount, so the same person added back gets the same login.
- Each group PUT carries the group's whole member list. When roles come
  from groups, a login's role is worked out from every group it is in after
  each change: the first mapped group's role, or the role field's default
  when it is in none. During a move Pocket ID may empty the old group before
  filling the new one, so someone can hold the default role for a moment;
  that errs toward less access. ``manage.py pocketid_scim_apply_roles``
  recomputes everyone, after the mapping changes.
- A member the app does not know is skipped and logged rather than failing
  the group, which would leave every role in it stale until fixed.
- Group changes lock the member logins they touch, in pk order, so two
  overlapping syncs cannot each work out a role from the other's half-done
  memberships.
"""

import logging
import re

from allauth.socialaccount.models import SocialAccount
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import FieldDoesNotExist, ValidationError
from django.db import transaction

from .. import links
from ..conf import PROVIDER_ID
from ..models import ScimGroup, ScimUser

logger = logging.getLogger("pocketid.scim")

ID_PATTERN = re.compile(r"[0-9]{1,18}")


class ScimError(Exception):
    """Refused, with the HTTP status and SCIM ``scimType`` to answer with."""

    def __init__(self, status: int, detail: str, scim_type: str | None = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.scim_type = scim_type


def config() -> dict | None:
    return getattr(settings, "POCKETID_SCIM", None)


def manages_roles() -> bool:
    cfg = config()
    return bool(cfg and cfg.get("role_field") and cfg.get("role_groups"))


def parse_id(value) -> int | None:
    """An app id as Pocket ID sends it back: ASCII digits only."""
    if isinstance(value, str) and ID_PATTERN.fullmatch(value):
        return int(value)
    return None


# --- Reading what Pocket ID sent ---------------------------------------------


def _text(value, key: str, *, max_length: int | None, required: bool = False) -> str:
    if value is None:
        if required:
            raise ScimError(400, f"{key} is required.", "invalidValue")
        return ""
    if not isinstance(value, str):
        raise ScimError(400, f"{key} must be a string.", "invalidValue")
    value = value.strip()
    if required and not value:
        raise ScimError(400, f"{key} is required.", "invalidValue")
    if max_length is not None and len(value) > max_length:
        raise ScimError(400, f"{key} is longer than {max_length} characters.", "invalidValue")
    return value


def _max_length(model, name: str) -> int | None:
    try:
        return model._meta.get_field(name).max_length
    except FieldDoesNotExist:
        return None


def _has_field(model, name: str) -> bool:
    try:
        model._meta.get_field(name)
    except FieldDoesNotExist:
        return False
    return True


def _user_fields(body: dict) -> dict:
    User = get_user_model()
    name = body.get("name") or {}
    if not isinstance(name, dict):
        raise ScimError(400, "name must be an object.", "invalidValue")
    emails = body.get("emails") or []
    if not isinstance(emails, list) or not all(isinstance(e, dict) for e in emails):
        raise ScimError(400, "emails must be a list of objects.", "invalidValue")
    chosen = next((e for e in emails if e.get("primary")), emails[0] if emails else {})
    active = body.get("active", True)
    if not isinstance(active, bool):
        raise ScimError(400, "active must be true or false.", "invalidValue")
    return {
        "external_id": _text(
            body.get("externalId"),
            "externalId",
            max_length=_max_length(ScimUser, "external_id"),
            required=True,
        ),
        "username": _text(
            body.get("userName"),
            "userName",
            max_length=_max_length(User, User.USERNAME_FIELD),
            required=True,
        ),
        "first_name": _text(
            name.get("givenName"), "name.givenName", max_length=_max_length(User, "first_name")
        ),
        "last_name": _text(
            name.get("familyName"), "name.familyName", max_length=_max_length(User, "last_name")
        ),
        "display_name": _text(
            body.get("displayName"),
            "displayName",
            max_length=_max_length(ScimUser, "display_name"),
        ),
        "email": _text(chosen.get("value"), "emails.value", max_length=_max_length(User, "email")),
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


def _default_role(field_name: str):
    field = get_user_model()._meta.get_field(field_name)
    return field.get_default() if field.has_default() else None


def _adoption_refusal(candidate) -> str | None:
    """Why this unlinked login may not be taken over by username, if it may not."""
    cfg = config() or {}
    if not cfg.get("adopt_by_username", True):
        return "exists and this app does not adopt logins"
    if not candidate.is_active:
        return "is deactivated"
    if candidate.is_superuser or candidate.is_staff:
        return "is a staff or superuser login"
    role_field = cfg.get("role_field")
    if role_field and getattr(candidate, role_field) != _default_role(role_field):
        return f"has the {getattr(candidate, role_field)!r} role"
    return None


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
    reason = _adoption_refusal(candidate)
    if reason:
        raise ScimError(
            409,
            f"The login {username!r} {reason}, so it is never taken over by username: "
            "link it to this Pocket ID user in the user admin if it is theirs.",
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
            setattr(user, name, fields[name])
    user.is_active = fields["active"]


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
    apply_role(user)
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
        pk = parse_id(member.get("value") if isinstance(member, dict) else None)
        if pk is None:
            logger.warning("SCIM group %s: skipped a member with an unusable id", group_name)
        else:
            wanted.append(pk)
    known = set(ScimUser.objects.filter(user_id__in=wanted).values_list("user_id", flat=True))
    for missing in sorted(set(wanted) - known):
        logger.warning("SCIM group %s: skipped unknown member %s", group_name, missing)
    return [pk for pk in dict.fromkeys(wanted) if pk in known]


def _group_fields(body: dict) -> dict:
    return {
        "external_id": _text(
            body.get("externalId"),
            "externalId",
            max_length=_max_length(ScimGroup, "external_id"),
            required=True,
        ),
        "display_name": _text(
            body.get("displayName"),
            "displayName",
            max_length=_max_length(ScimGroup, "display_name"),
            required=True,
        ),
    }


def _lock_users(user_ids) -> list:
    """Lock these logins, in pk order, for the rest of the transaction."""
    return list(
        get_user_model().objects.select_for_update().filter(pk__in=set(user_ids)).order_by("pk")
    )


def apply_role(user) -> None:
    """The first mapped group's role, or the role field's default in none."""
    if not manages_roles():
        return
    cfg = config()
    field = cfg["role_field"]
    in_groups = set(user.pocketid_scim_groups.values_list("external_id", flat=True))
    role = next(
        (role for group_id, role in cfg["role_groups"] if group_id in in_groups),
        _default_role(field),
    )
    if role is None or getattr(user, field) == role:
        return
    logger.info("SCIM role of %s: %s -> %s", user.get_username(), getattr(user, field), role)
    setattr(user, field, role)
    user.save(update_fields=[field])


def apply_all_roles() -> int:
    """Recompute every provisioned login's role; the number changed."""
    if not manages_roles():
        return 0
    field = config()["role_field"]
    changed = 0
    with transaction.atomic():
        for user in _lock_users(ScimUser.objects.values_list("user_id", flat=True)):
            before = getattr(user, field)
            apply_role(user)
            changed += getattr(user, field) != before
    return changed


@transaction.atomic
def create_group(body: dict) -> ScimGroup:
    fields = _group_fields(body)
    if ScimGroup.objects.filter(external_id=fields["external_id"]).exists():
        raise ScimError(409, "This Pocket ID group is already provisioned.", "uniqueness")
    members = _member_ids(body, fields["display_name"])
    users = _lock_users(members)
    group = ScimGroup.objects.create(**fields)
    group.members.set(members)
    for user in users:
        apply_role(user)
    return group


@transaction.atomic
def update_group(group: ScimGroup, body: dict) -> ScimGroup:
    fields = _group_fields(body)
    if fields["external_id"] != group.external_id:
        raise ScimError(400, "externalId cannot change.", "mutability")
    group = ScimGroup.objects.select_for_update().get(pk=group.pk)
    members = _member_ids(body, fields["display_name"])
    before = set(group.members.values_list("pk", flat=True))
    users = _lock_users(before | set(members))
    group.display_name = fields["display_name"]
    group.save()
    group.members.set(members)
    for user in users:
        apply_role(user)
    return group


@transaction.atomic
def delete_group(group: ScimGroup) -> None:
    group = ScimGroup.objects.select_for_update().get(pk=group.pk)
    users = _lock_users(group.members.values_list("pk", flat=True))
    group.delete()
    for user in users:
        apply_role(user)
