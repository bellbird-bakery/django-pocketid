"""Settings for Pocket ID sign-in, built from the environment.

Pure functions, in the style of the project's runtime_config: they fail
closed rather than start an app nobody can sign in to.
"""

from collections.abc import Mapping
from typing import Any

from django.core.exceptions import ImproperlyConfigured

PROVIDER_ID = "pocketid"
ENV_NAMES = ("POCKETID_ISSUER", "POCKETID_CLIENT_ID", "POCKETID_CLIENT_SECRET")

# After the project's own apps: a project's templates override these, and
# this app's override allauth's.
INSTALLED_APPS = [
    "pocketid",
    "allauth",
    "allauth.account",
    "allauth.socialaccount",
    "allauth.socialaccount.providers.openid_connect",
]
MIDDLEWARE = "allauth.account.middleware.AccountMiddleware"
# ModelBackend stays: admin permissions and the password form need it, and
# every existing session names it.
AUTHENTICATION_BACKENDS = [
    "django.contrib.auth.backends.ModelBackend",
    "allauth.account.auth_backends.AuthenticationBackend",
]


def password_login_enabled(env: Mapping[str, str], name: str, *, default: bool) -> bool:
    """Whether the sign-in page offers the username and password form.

    ``name`` is the project's own variable (for example ``MYAPP_PASSWORD_LOGIN``):
    ``1`` or ``0``; blank means ``default``.
    """
    value = env.get(name, "").strip()
    if not value:
        return default
    if value not in ("0", "1"):
        raise ImproperlyConfigured(f"{name} must be 0 or 1")
    return value == "1"


def pocketid_config(
    env: Mapping[str, str], *, debug: bool, password_login: bool, password_login_name: str
) -> dict[str, str] | None:
    """The Pocket ID OIDC client, or ``None`` when none is configured.

    All three settings or none: half a configuration renders a button that
    can only fail. Outside debug the issuer must be ``https``, and having
    neither Pocket ID nor password login refuses to start, since nobody
    could sign in.
    """
    values = {name: env.get(name, "").strip() for name in ENV_NAMES}
    if not any(values.values()):
        if not debug and not password_login:
            raise ImproperlyConfigured(
                "Set POCKETID_ISSUER, POCKETID_CLIENT_ID and POCKETID_CLIENT_SECRET "
                f"(or {password_login_name}=1) when DJANGO_DEBUG=0: nobody could sign in."
            )
        return None
    if not all(values.values()):
        raise ImproperlyConfigured(
            "Set all of POCKETID_ISSUER, POCKETID_CLIENT_ID and POCKETID_CLIENT_SECRET, or none."
        )
    issuer = values["POCKETID_ISSUER"].rstrip("/")
    if not debug and not issuer.startswith("https://"):
        raise ImproperlyConfigured("POCKETID_ISSUER must be an https:// URL when DJANGO_DEBUG=0")
    return {
        "issuer": issuer,
        "client_id": values["POCKETID_CLIENT_ID"],
        "client_secret": values["POCKETID_CLIENT_SECRET"],
    }


def allauth_settings(config: dict[str, str] | None, *, debug: bool) -> dict[str, Any]:
    """allauth's settings, social-only, for ``globals().update()`` in settings.py.

    allauth's own account views (password, sign-up, email) are never routed:
    the username and password form is Django's, in ``pocketid.views``.
    """
    values: dict[str, Any] = {
        "POCKETID": config,
        "ACCOUNT_ADAPTER": "pocketid.adapters.AccountAdapter",
        "SOCIALACCOUNT_ADAPTER": "pocketid.adapters.SocialAccountAdapter",
        "SOCIALACCOUNT_ONLY": True,
        "ACCOUNT_EMAIL_VERIFICATION": "none",
        "SOCIALACCOUNT_AUTO_SIGNUP": False,
        # A GET that starts a sign-in can be triggered by another site; the
        # button POSTs.
        "SOCIALACCOUNT_LOGIN_ON_GET": False,
        # Who someone is comes from the subject id alone, never from email.
        "SOCIALACCOUNT_EMAIL_AUTHENTICATION": False,
        "SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT": False,
        # The app never calls Pocket ID on a person's behalf.
        "SOCIALACCOUNT_STORE_TOKENS": False,
        "SOCIALACCOUNT_PROVIDERS": {
            "openid_connect": {
                "APPS": (
                    [
                        {
                            "provider_id": PROVIDER_ID,
                            "name": "Pocket ID",
                            "client_id": config["client_id"],
                            "secret": config["client_secret"],
                            "settings": {
                                "server_url": config["issuer"],
                                "token_auth_method": "client_secret_basic",
                                "oauth_pkce_enabled": True,
                            },
                        }
                    ]
                    if config
                    else []
                ),
            },
        },
    }
    if not debug:
        # The callback URL sent to Pocket ID must be https, which its client
        # registration expects exactly.
        values["ACCOUNT_DEFAULT_HTTP_PROTOCOL"] = "https"
    return values
