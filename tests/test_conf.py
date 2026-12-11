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


# --- SCIM ---------------------------------------------------------------------------

SCIM_TOKEN = "s" * 40


def test_scim_is_off_without_a_token():
    from pocketid.conf import scim_config

    assert scim_config({}, role_field="role") is None


def test_scim_settings_need_the_token():
    from pocketid.conf import scim_config

    with pytest.raises(ImproperlyConfigured, match="need POCKETID_SCIM_TOKEN"):
        scim_config({"POCKETID_SCIM_HOSTS": "app-web"})


def test_scim_refuses_a_short_token():
    from pocketid.conf import scim_config

    with pytest.raises(ImproperlyConfigured, match="at least 32"):
        scim_config({"POCKETID_SCIM_TOKEN": "short", "POCKETID_SCIM_HOSTS": "app-web"})


def test_scim_needs_its_internal_hosts():
    from pocketid.conf import scim_config

    with pytest.raises(ImproperlyConfigured, match="POCKETID_SCIM_HOSTS"):
        scim_config({"POCKETID_SCIM_TOKEN": SCIM_TOKEN})


def test_scim_role_groups_are_parsed_in_order():
    from pocketid.conf import scim_config

    cfg = scim_config(
        {
            "POCKETID_SCIM_TOKEN": SCIM_TOKEN,
            "POCKETID_SCIM_HOSTS": "app-web, app-web.internal",
            "POCKETID_SCIM_ROLE_GROUPS": "g-admin=admin, g-staff=staff",
        },
        role_field="role",
    )
    assert cfg == {
        "token": SCIM_TOKEN,
        "hosts": ["app-web", "app-web.internal"],
        "role_field": "role",
        "role_groups": [("g-admin", "admin"), ("g-staff", "staff")],
        "adopt_by_username": True,
    }


@pytest.mark.parametrize("bad", ["g-admin", "=admin", "g-admin="])
def test_scim_refuses_a_malformed_role_group(bad):
    from pocketid.conf import scim_config

    env = {
        "POCKETID_SCIM_TOKEN": SCIM_TOKEN,
        "POCKETID_SCIM_HOSTS": "app-web",
        "POCKETID_SCIM_ROLE_GROUPS": bad,
    }
    with pytest.raises(ImproperlyConfigured, match="<group id>=<role>"):
        scim_config(env, role_field="role")


def test_scim_role_groups_need_an_app_that_takes_roles_from_them():
    from pocketid.conf import scim_config

    env = {
        "POCKETID_SCIM_TOKEN": SCIM_TOKEN,
        "POCKETID_SCIM_HOSTS": "app-web",
        "POCKETID_SCIM_ROLE_GROUPS": "g=admin",
    }
    with pytest.raises(ImproperlyConfigured, match="keeps roles in its own admin"):
        scim_config(env)


def test_scim_without_role_groups_keeps_the_role_field_for_adoption_checks():
    from pocketid.conf import scim_config

    env = {"POCKETID_SCIM_TOKEN": SCIM_TOKEN, "POCKETID_SCIM_HOSTS": "app-web"}
    cfg = scim_config(env, role_field="role")
    assert (cfg["role_field"], cfg["role_groups"]) == ("role", [])


def test_scim_adopts_by_username_unless_the_app_turns_it_off():
    from pocketid.conf import scim_config

    env = {"POCKETID_SCIM_TOKEN": SCIM_TOKEN, "POCKETID_SCIM_HOSTS": "app-web"}
    assert scim_config(env)["adopt_by_username"] is True
    assert scim_config(env, adopt_by_username=False)["adopt_by_username"] is False
