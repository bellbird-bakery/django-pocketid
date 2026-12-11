"""pocketid.conf: the environment to settings, failing closed."""

import pytest
from django.core.exceptions import ImproperlyConfigured

from pocketid.conf import allauth_settings, password_login_enabled, pocketid_config

FLAG = "MYAPP_PASSWORD_LOGIN"
POCKETID_ENV = {
    "POCKETID_ISSUER": "https://auth.example.nz/",
    "POCKETID_CLIENT_ID": "client",
    "POCKETID_CLIENT_SECRET": "secret",
}


def config(env, *, debug=False, password_login=True):
    return pocketid_config(
        env, debug=debug, password_login=password_login, password_login_name=FLAG
    )


@pytest.mark.parametrize(
    ("value", "default", "expected"),
    [("", True, True), ("", False, False), ("1", False, True), ("0", True, False)],
)
def test_password_login_flag(value, default, expected):
    assert password_login_enabled({FLAG: value}, FLAG, default=default) is expected


def test_password_login_flag_rejects_anything_but_0_or_1():
    with pytest.raises(ImproperlyConfigured, match=f"{FLAG} must be 0 or 1"):
        password_login_enabled({FLAG: "yes"}, FLAG, default=True)


def test_production_with_nothing_set_keeps_password_login_and_no_pocket_id():
    """An unchanged .env.production deploys as before: passwords, no button."""
    assert config({}) is None


def test_production_with_neither_way_in_refuses_to_start():
    with pytest.raises(ImproperlyConfigured, match=f"or {FLAG}=1"):
        config({}, password_login=False)


def test_a_full_pocket_id_client_is_parsed_with_the_issuer_trimmed():
    assert config(POCKETID_ENV) == {
        "issuer": "https://auth.example.nz",
        "client_id": "client",
        "client_secret": "secret",
    }


@pytest.mark.parametrize("missing", sorted(POCKETID_ENV))
def test_half_a_pocket_id_client_refuses_to_start(missing):
    env = {**POCKETID_ENV, missing: ""}
    with pytest.raises(ImproperlyConfigured, match="or none"):
        config(env, debug=True)


def test_production_refuses_a_plain_http_issuer():
    env = {**POCKETID_ENV, "POCKETID_ISSUER": "http://auth.example.nz"}
    with pytest.raises(ImproperlyConfigured, match="https"):
        config(env)
    assert config(env, debug=True)["issuer"] == "http://auth.example.nz"


def test_allauth_settings_register_one_pkce_client_and_no_email_matching():
    values = allauth_settings(config(POCKETID_ENV), debug=False)
    (app,) = values["SOCIALACCOUNT_PROVIDERS"]["openid_connect"]["APPS"]
    assert app["provider_id"] == "pocketid"
    assert app["settings"] == {
        "server_url": "https://auth.example.nz",
        "token_auth_method": "client_secret_basic",
        "oauth_pkce_enabled": True,
    }
    assert values["SOCIALACCOUNT_EMAIL_AUTHENTICATION"] is False
    assert values["SOCIALACCOUNT_AUTO_SIGNUP"] is False
    assert values["SOCIALACCOUNT_LOGIN_ON_GET"] is False
    assert values["ACCOUNT_DEFAULT_HTTP_PROTOCOL"] == "https"


def test_allauth_settings_without_a_client_register_none():
    values = allauth_settings(None, debug=True)
    assert values["SOCIALACCOUNT_PROVIDERS"]["openid_connect"]["APPS"] == []
    assert "ACCOUNT_DEFAULT_HTTP_PROTOCOL" not in values
