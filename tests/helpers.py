"""Shared set-up for the tests."""

from pocketid.conf import PROVIDER_ID, allauth_settings

ISSUER = "https://auth.example.nz"
DISCOVERY = {
    "issuer": ISSUER,
    "authorization_endpoint": f"{ISSUER}/authorize",
    "token_endpoint": f"{ISSUER}/api/oidc/token",
    "userinfo_endpoint": f"{ISSUER}/api/oidc/userinfo",
    "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
}


def configure_pocketid(settings, *, enabled=True):
    """Settings as settings.py builds them, with or without a Pocket ID client."""
    config = (
        {"issuer": ISSUER, "client_id": "app-client", "client_secret": "s3cret"}
        if enabled
        else None
    )
    for name, value in allauth_settings(config, debug=True).items():
        setattr(settings, name, value)


__all__ = ["DISCOVERY", "ISSUER", "PROVIDER_ID", "configure_pocketid"]
