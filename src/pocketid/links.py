"""The link between a login and a Pocket ID identity: one ``SocialAccount``.

Set only by an admin, in the user admin (``admin.PocketIDUserAdminMixin``).
"""

from allauth.socialaccount.models import SocialAccount
from django.core.exceptions import ValidationError
from django.db.models import Exists, OuterRef

from .conf import PROVIDER_ID


def _links():
    return SocialAccount.objects.filter(provider=PROVIDER_ID)


def linked_uid(user) -> str:
    """The Pocket ID user ID linked to this login, or ``""``."""
    if user.pk is None:
        return ""
    return _links().filter(user=user).values_list("uid", flat=True).first() or ""


def check_link(user, uid: str) -> None:
    """Refuse an ID already linked to another login, naming that login."""
    uid = uid.strip()
    if not uid:
        return
    holder = _links().filter(uid=uid).exclude(user_id=user.pk).select_related("user").first()
    if holder is not None:
        raise ValidationError(
            "This Pocket ID user ID is already linked to %(login)s.",
            code="pocketid_taken",
            params={"login": holder.user.get_username()},
        )


def set_link(user, uid: str) -> None:
    """Create, move or (for a blank ``uid``) delete this login's one link."""
    uid = uid.strip()
    check_link(user, uid)
    current = _links().filter(user=user)
    if uid and list(current.values_list("uid", flat=True)) == [uid]:
        return
    current.delete()
    if uid:
        SocialAccount.objects.create(user=user, provider=PROVIDER_ID, uid=uid)


def with_passkey(users):
    """Annotate ``has_passkey`` on a User queryset, in the same query."""
    return users.annotate(has_passkey=Exists(_links().filter(user=OuterRef("pk"))))


def unregister_allauth_admin(site) -> None:
    """The user page is the only place a link is edited, and no app, token or
    email address lives in the database, so allauth's own admin pages go."""
    from allauth.account.models import EmailAddress
    from allauth.socialaccount.models import SocialApp, SocialToken

    for model in (SocialApp, SocialToken, SocialAccount, EmailAddress):
        if site.is_registered(model):
            site.unregister(model)
