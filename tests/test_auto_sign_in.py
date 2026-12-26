"""Behind Cloudflare Access, the sign-in page starts the sign-in by itself, once."""

from urllib.parse import urlsplit

import pytest
import requests
from allauth.socialaccount.internal.statekit import STATES_SESSION_KEY
from allauth.socialaccount.providers.openid_connect.views import OpenIDConnectOAuth2Adapter
from django.template.loader import render_to_string

from tests.helpers import DISCOVERY, ISSUER

pytestmark = pytest.mark.django_db

ACCESS = {"Cf-Access-Jwt-Assertion": "anything"}
LOGIN = "/accounts/login/"


@pytest.fixture(autouse=True)
def discovery(monkeypatch):
    monkeypatch.setattr(
        OpenIDConnectOAuth2Adapter, "openid_config", property(lambda self: DISCOVERY)
    )


def started(response):
    return response.status_code == 302 and response.url.startswith(f"{ISSUER}/authorize?")


def shows_page(response):
    return response.status_code == 200 and "Log in with a passkey" in response.content.decode()


def stashed_states(client):
    return [stashed[0] for stashed in client.session[STATES_SESSION_KEY].values()]


def test_a_visit_through_access_goes_straight_to_pocket_id(client, pocketid):
    response = client.get(LOGIN, headers=ACCESS)
    assert started(response)
    assert "code_challenge_method=S256" in urlsplit(response.url).query
    assert "no-store" in response["Cache-Control"]
    assert [state["process"] for state in stashed_states(client)] == ["login"]


def test_a_visit_not_through_access_gets_the_page(client, pocketid):
    assert shows_page(client.get(LOGIN))


def test_it_starts_once_per_session_so_a_failure_cannot_loop(client, pocketid):
    assert started(client.get(LOGIN, headers=ACCESS))
    assert shows_page(client.get(LOGIN, headers=ACCESS))


def test_signing_out_lands_on_the_page_and_stays_signed_out(auth_client, pocketid):
    response = auth_client.post("/accounts/logout/", headers=ACCESS)
    assert response.status_code == 302
    assert "_auth_user_id" not in auth_client.session
    assert shows_page(auth_client.get(response.url, headers=ACCESS))


def test_signing_out_away_from_access_leaves_no_session(auth_client, pocketid):
    auth_client.post("/accounts/logout/")
    assert not auth_client.session.keys()


def test_next_is_carried(client, pocketid):
    client.get(f"{LOGIN}?next=/somewhere/", headers=ACCESS)
    assert [state["next"] for state in stashed_states(client)] == ["/somewhere/"]


@pytest.mark.parametrize("url", ["https://evil.example/", "//evil.example/", "javascript:alert(1)"])
def test_an_offsite_next_is_dropped(client, pocketid, url):
    assert started(client.get(LOGIN, {"next": url}, headers=ACCESS))
    assert all("next" not in state for state in stashed_states(client))


@pytest.mark.parametrize(
    "error", [requests.ConnectionError(), requests.HTTPError("502"), ValueError("not JSON")]
)
def test_with_pocket_id_down_the_page_shows(client, pocketid, monkeypatch, error):
    def fail(self):
        raise error

    monkeypatch.setattr(OpenIDConnectOAuth2Adapter, "openid_config", property(fail))
    response = client.get(LOGIN, headers=ACCESS)
    assert shows_page(response)
    assert 'name="password"' in response.content.decode()


def test_a_password_sign_in_still_works_through_access(client, user, pocketid):
    client.get(LOGIN, headers=ACCESS)
    client.post(LOGIN, {"username": "staff", "password": "pw"}, headers=ACCESS)
    assert client.session["_auth_user_id"] == str(user.pk)


def test_someone_signed_in_is_not_sent_to_pocket_id(auth_client, pocketid):
    assert auth_client.get(LOGIN, headers=ACCESS).status_code == 200


@pytest.mark.parametrize(
    "extra",
    [{"Sec-Fetch-Dest": "iframe"}, {"Sec-Fetch-Dest": "empty"}, {"Sec-Purpose": "prefetch"}],
)
def test_only_a_person_opening_the_page_starts_it(client, pocketid, extra):
    assert shows_page(client.get(LOGIN, headers={**ACCESS, **extra}))
    assert started(client.get(LOGIN, headers={**ACCESS, "Sec-Fetch-Dest": "document"}))


def test_without_pocket_id_the_page_shows(client, no_pocketid):
    assert client.get(LOGIN, headers=ACCESS).status_code == 200


def test_a_project_can_turn_it_off(client, pocketid, settings):
    settings.POCKETID_AUTO_SIGN_IN = False
    assert shows_page(client.get(LOGIN, headers=ACCESS))


@pytest.mark.parametrize(
    "path", ["inactive/", "3rdparty/login/cancelled/", "3rdparty/login/error/"]
)
def test_every_dead_end_links_back_to_the_page(client, pocketid, path):
    page = client.get(f"/accounts/{path}").content.decode()
    assert f'href="{LOGIN}"' in page


def test_a_refused_identity_links_back_to_the_page():
    assert f'href="{LOGIN}"' in render_to_string("pocketid/refused.html")
