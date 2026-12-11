"""Who a Pocket ID sign-in becomes, and who it is refused.

Driven through allauth's own completion flow with a SocialLogin built by the
provider from claims, as the callback builds one after verifying the ID
token. Only an identity an admin has linked signs in; nothing a sign-in
carries (email, name, groups) decides who someone is or is copied onto a
login.
"""

import logging

import pytest
from allauth.core import context
from allauth.socialaccount.adapter import get_adapter
from allauth.socialaccount.internal.flows.login import complete_login
from allauth.socialaccount.models import SocialAccount
from django.contrib.auth import login
from django.contrib.auth.middleware import AuthenticationMiddleware
from django.contrib.messages.middleware import MessageMiddleware
from django.contrib.sessions.middleware import SessionMiddleware
from django.test import RequestFactory
from django.urls import reverse

from tests.helpers import PROVIDER_ID, configure_pocketid

pytestmark = pytest.mark.django_db

SUB = "8f1d2c3b-0000-4000-8000-000000000001"


@pytest.fixture(autouse=True)
def pocketid(settings):
    configure_pocketid(settings)


def _request(user=None):
    request = RequestFactory().get("/accounts/oidc/pocketid/login/callback/")
    SessionMiddleware(lambda r: None).process_request(request)
    AuthenticationMiddleware(lambda r: None).process_request(request)
    MessageMiddleware(lambda r: None).process_request(request)
    if user is not None:
        login(request, user, backend="django.contrib.auth.backends.ModelBackend")
    return request


def _sign_in(request, *, sub=SUB, email="someone@example.com", process="login", next_url=None):
    """Complete a Pocket ID sign-in for these claims, as the callback does."""
    claims = {
        "sub": sub,
        "email": email,
        "email_verified": True,
        "name": "Claimed Name",
        "given_name": "Claimed",
        "family_name": "Name",
        "groups": ["admin"],
    }
    with context.request_context(request):
        provider = get_adapter().get_provider(request, PROVIDER_ID)
        sociallogin = provider.sociallogin_from_response(
            request, {"userinfo": claims, "id_token": claims}
        )
        sociallogin.state = {"process": process}
        if next_url:
            sociallogin.state["next"] = next_url
        return complete_login(request, sociallogin)


def _signed_in_pk(request):
    pk = request.session.get("_auth_user_id")
    return int(pk) if pk is not None else None


def _link(user, sub=SUB):
    return SocialAccount.objects.create(user=user, provider=PROVIDER_ID, uid=sub)


def _snapshot(user):
    user.refresh_from_db()
    return (user.role, user.email, user.first_name, user.last_name, user.is_staff, user.username)


# --- A linked identity -------------------------------------------------------


def test_a_linked_identity_signs_in_as_its_login(user):
    _link(user)
    request = _request()

    response = _sign_in(request)

    assert response.status_code == 302
    assert response.url == reverse("home")
    assert _signed_in_pk(request) == user.pk


def test_a_linked_identity_lands_on_next(user):
    _link(user)
    request = _request()

    response = _sign_in(request, next_url="/somewhere/")

    assert response.url == "/somewhere/"
    assert _signed_in_pk(request) == user.pk


def test_a_passkey_sign_in_keeps_a_persistent_session(user, settings):
    _link(user)
    request = _request()

    _sign_in(request)

    assert request.session.get_expire_at_browser_close() is False
    assert request.session.get_expiry_age() == settings.SESSION_COOKIE_AGE


def test_a_sign_in_copies_no_claim_onto_the_login(user):
    _link(user)
    before = _snapshot(user)

    _sign_in(_request(), email="claimed@example.com")

    assert _snapshot(user) == before


def test_a_linked_identity_signs_in_whatever_email_it_carries(user, admin_user):
    """Email decides nothing: one matching another login does not redirect it."""
    admin_user.email = "boss@example.com"
    admin_user.save()
    _link(user)
    request = _request()

    _sign_in(request, email="boss@example.com")

    assert _signed_in_pk(request) == user.pk


# --- Refusals ----------------------------------------------------------------


def test_an_unlinked_identity_is_refused(user, caplog):
    request = _request()

    with caplog.at_level(logging.WARNING, logger="pocketid.adapters"):
        response = _sign_in(request)

    assert response.status_code == 403
    assert "This passkey is not linked to a login here yet" in response.content.decode()
    assert _signed_in_pk(request) is None
    assert f"Pocket ID sign-in refused: sub={SUB}" in caplog.text


def test_an_unlinked_identity_is_refused_even_when_its_email_matches_a_login(user):
    user.email = "staff@example.com"
    user.save()
    request = _request()

    response = _sign_in(request, email="staff@example.com")

    assert response.status_code == 403
    assert _signed_in_pk(request) is None


def test_another_identity_carrying_a_linked_logins_email_is_refused(user):
    """The link is by subject id: a second sub with the first's email is refused."""
    user.email = "staff@example.com"
    user.save()
    _link(user)
    request = _request()

    response = _sign_in(request, sub="another-sub", email=user.email)

    assert response.status_code == 403
    assert _signed_in_pk(request) is None


def test_the_refusal_page_names_no_login(user):
    user.email = "staff@example.com"
    user.save()

    page = _sign_in(_request(), email="staff@example.com").content.decode()

    assert "staff@example.com" not in page
    assert ">staff<" not in page


@pytest.mark.parametrize("linked", [True, False])
def test_a_request_already_signed_in_is_refused(user, admin_user, linked):
    if linked:
        _link(user)
    request = _request(user=admin_user)

    response = _sign_in(request)

    assert response.status_code == 403
    assert _signed_in_pk(request) == admin_user.pk


@pytest.mark.parametrize("process", ["connect", "redirect"])
def test_only_a_plain_sign_in_is_accepted(user, process):
    _link(user)
    request = _request()

    response = _sign_in(request, process=process)

    assert response.status_code == 403
    assert _signed_in_pk(request) is None


def test_no_refusal_creates_a_login_or_a_link(user, admin_user, django_user_model):
    users = django_user_model.objects.count()

    _sign_in(_request(), email="anyone@example.com")
    _sign_in(_request(user=admin_user))
    _sign_in(_request(), process="connect")

    assert django_user_model.objects.count() == users
    assert not SocialAccount.objects.exists()


def test_signup_is_closed_on_both_adapters():
    from allauth.account.adapter import get_adapter as get_account_adapter

    request = _request()
    assert get_account_adapter(request).is_open_for_signup(request) is False
    assert get_adapter(request).is_open_for_signup(request, None) is False


def test_an_inactive_login_with_a_link_gets_the_inactive_page_and_no_session(client, user):
    user.is_active = False
    user.save()
    _link(user)
    request = _request()

    response = _sign_in(request)

    assert response.status_code == 302
    assert response.url == reverse("account_inactive")
    assert _signed_in_pk(request) is None
    assert "This login is switched off" in client.get(response.url).content.decode()
