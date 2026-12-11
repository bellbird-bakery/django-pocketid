"""The sign-in surface: what /accounts/ routes, the sign-in page, and admin."""

from urllib.parse import parse_qs, urlsplit

import pytest
from allauth.socialaccount.internal.statekit import STATES_SESSION_KEY
from allauth.socialaccount.providers.openid_connect.views import OpenIDConnectOAuth2Adapter
from django.urls import get_resolver, reverse

from tests.helpers import DISCOVERY, ISSUER, PROVIDER_ID

pytestmark = pytest.mark.django_db


@pytest.fixture
def discovery(monkeypatch):
    """Pocket ID's discovery document, without a network call."""
    monkeypatch.setattr(
        OpenIDConnectOAuth2Adapter, "openid_config", property(lambda self: DISCOVERY)
    )


def provider_login_path():
    return reverse("openid_connect_login", kwargs={"provider_id": PROVIDER_ID})


# --- What is gone ------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/accounts/password_reset/",
        "/accounts/password_reset/done/",
        "/accounts/reset/MQ/set-password/",
        "/accounts/reset/done/",
        "/accounts/password_change/",
        "/accounts/password_change/done/",
        "/accounts/signup/",
        "/accounts/password/reset/",
        "/accounts/email/",
        "/accounts/3rdparty/",
        "/accounts/3rdparty/signup/",
        "/accounts/social/connections/",
        f"/accounts/oidc/{PROVIDER_ID}/logout/",
        f"/accounts/oidc/{PROVIDER_ID}/logout/backchannel/",
    ],
)
def test_routes_this_project_does_not_offer_are_404(client, pocketid, path):
    assert client.get(path).status_code == 404
    assert client.post(path).status_code == 404


def _routes(patterns, prefix=""):
    for pattern in patterns:
        if hasattr(pattern, "url_patterns"):
            yield from _routes(pattern.url_patterns, prefix + str(pattern.pattern))
        else:
            yield prefix + str(pattern.pattern), pattern.name


def test_accounts_routes_are_pinned():
    """Everything under /accounts/ is login-less by nature, so a new route
    there fails here until someone decides it should be public."""
    routes = sorted(
        (path, name)
        for path, name in _routes(get_resolver().url_patterns)
        if path.startswith("accounts/")
    )
    assert routes == sorted(
        [
            ("accounts/login/", "login"),
            ("accounts/login/", "account_login"),
            ("accounts/logout/", "logout"),
            ("accounts/logout/", "account_logout"),
            ("accounts/inactive/", "account_inactive"),
            ("accounts/3rdparty/login/cancelled/", "socialaccount_login_cancelled"),
            ("accounts/3rdparty/login/error/", "socialaccount_login_error"),
            ("accounts/oidc/<str:provider_id>/login/", "openid_connect_login"),
            ("accounts/oidc/<str:provider_id>/login/callback/", "openid_connect_callback"),
        ]
    )


# --- The sign-in page --------------------------------------------------------


def test_page_offers_the_passkey_and_the_password_form(client, pocketid):
    page = client.get("/accounts/login/").content.decode()
    assert "Log in with a passkey" in page
    assert f'action="{provider_login_path()}' in page
    assert 'name="password"' in page


def test_page_without_pocket_id_is_the_password_form_alone(client, no_pocketid):
    page = client.get("/accounts/login/").content.decode()
    assert "passkey" not in page
    assert 'name="password"' in page


def test_with_password_login_off_the_page_is_the_passkey_alone(client, user, pocketid, settings):
    settings.PASSWORD_LOGIN_ENABLED = False
    page = client.get("/accounts/login/").content.decode()
    assert "Log in with a passkey" in page
    assert 'name="password"' not in page
    response = client.post("/accounts/login/", {"username": "staff", "password": "pw"})
    assert response.status_code == 405
    assert "_auth_user_id" not in client.session


def test_with_neither_way_in_the_page_says_so(client, no_pocketid, settings):
    settings.PASSWORD_LOGIN_ENABLED = False
    assert "Sign-in is not set up" in client.get("/accounts/login/").content.decode()


def test_the_page_uses_the_sign_in_card(client, pocketid):
    assert 'class="sign-in"' in client.get("/accounts/login/").content.decode()


# --- Carrying next ------------------------------------------------------------


def test_a_signed_out_visit_carries_next_into_both_ways_in(client, pocketid):
    response = client.get("/", follow=True)
    assert response.redirect_chain[0][0] == "/accounts/login/?next=/"
    assert response.content.decode().count('name="next" value="/"') == 2


def test_password_sign_in_lands_on_next(client, user):
    response = client.post(
        "/accounts/login/?next=/somewhere/",
        {"username": "staff", "password": "pw", "next": "/somewhere/"},
    )
    assert response.status_code == 302
    assert response.url == "/somewhere/"


def test_passkey_sign_in_keeps_next_in_its_state(client, pocketid, discovery):
    client.post(provider_login_path(), {"next": "/somewhere/"})
    states = [stashed[0] for stashed in client.session[STATES_SESSION_KEY].values()]
    assert [state["next"] for state in states] == ["/somewhere/"]


def test_passkey_sign_in_refuses_an_offsite_next(client, pocketid, discovery):
    client.post(provider_login_path(), {"next": "https://evil.example/"})
    states = [stashed[0] for stashed in client.session[STATES_SESSION_KEY].values()]
    assert all("next" not in state for state in states)


# --- The provider login ------------------------------------------------------


def test_provider_login_refuses_to_start_on_a_get(client, pocketid, discovery):
    response = client.get(provider_login_path())
    assert response.status_code == 200
    assert 'method="post"' in response.content.decode()


def test_provider_login_post_redirects_to_pocket_id_with_pkce(client, pocketid, discovery):
    response = client.post(provider_login_path())
    assert response.status_code == 302
    url = urlsplit(response.url)
    assert f"{url.scheme}://{url.netloc}{url.path}" == f"{ISSUER}/authorize"
    query = parse_qs(url.query)
    assert query["client_id"] == ["app-client"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"]
    assert query["state"]
    assert query["redirect_uri"] == [
        f"http://testserver/accounts/oidc/{PROVIDER_ID}/login/callback/"
    ]


def test_provider_login_is_404_with_no_provider_configured(client, no_pocketid):
    assert client.post(provider_login_path()).status_code == 404


# --- Signing out and the session ---------------------------------------------


def test_sign_out_is_a_post_that_lands_on_the_sign_in_page(auth_client):
    response = auth_client.post("/accounts/logout/")
    assert response.status_code == 302
    assert response.url == reverse("login")
    assert "_auth_user_id" not in auth_client.session


def test_password_sign_in_keeps_a_persistent_session(client, user, settings):
    client.post("/accounts/login/", {"username": "staff", "password": "pw"})
    assert client.session.get_expire_at_browser_close() is False
    assert client.session.get_expiry_age() == settings.SESSION_COOKIE_AGE


# --- Django admin ------------------------------------------------------------


def test_admin_login_sends_an_anonymous_visit_to_the_sign_in_page(client):
    response = client.get("/admin/login/")
    assert response.status_code == 302
    assert urlsplit(response.url).path == "/accounts/login/"


def test_admin_login_takes_no_password_of_its_own(client, user):
    user.is_staff = True
    user.save()
    response = client.post("/admin/login/", {"username": "staff", "password": "pw"})
    assert response.status_code == 302
    assert "_auth_user_id" not in client.session


def test_admin_login_refuses_a_signed_in_login_that_is_not_staff(auth_client):
    assert auth_client.get("/admin/login/").status_code == 403


def test_allauths_own_admin_pages_are_gone(client, django_user_model):
    client.force_login(django_user_model.objects.create_superuser(username="root", password="pw"))
    for path in (
        "/admin/socialaccount/socialaccount/",
        "/admin/socialaccount/socialapp/",
        "/admin/account/emailaddress/",
    ):
        assert client.get(path).status_code == 404, path
