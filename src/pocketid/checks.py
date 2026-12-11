from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import checks
from django.http.request import validate_host


@checks.register()
def check_scim_settings(app_configs, **kwargs):
    """POCKETID_SCIM's hosts must be allowed, and its role mapping must name a
    real field, real roles, and a field with a default to fall back to."""
    cfg = getattr(settings, "POCKETID_SCIM", None)
    if not cfg:
        return []
    errors = [
        checks.Error(
            f"POCKETID_SCIM_HOSTS has {host!r}, which is not in ALLOWED_HOSTS: Pocket ID's "
            "calls would get a 400. Add the SCIM hosts to ALLOWED_HOSTS.",
            id="pocketid.E003",
        )
        for host in cfg["hosts"]
        if not validate_host(host.lower(), settings.ALLOWED_HOSTS)
    ]
    if not cfg.get("role_field"):
        return errors
    User = get_user_model()
    try:
        field = User._meta.get_field(cfg["role_field"])
    except Exception:
        return [
            *errors,
            checks.Error(
                f"POCKETID_SCIM role_field {cfg['role_field']!r} is not a field of "
                f"{User.__name__}.",
                id="pocketid.E001",
            ),
        ]
    allowed = {str(value) for value, _ in field.flatchoices} if field.choices else None
    errors += [
        checks.Error(
            f"POCKETID_SCIM_ROLE_GROUPS maps a group to {role!r}, which is not a "
            f"{cfg['role_field']} of {User.__name__}.",
            id="pocketid.E002",
        )
        for _, role in cfg["role_groups"]
        if allowed is not None and role not in allowed
    ]
    if cfg["role_groups"] and not field.has_default():
        errors.append(
            checks.Error(
                f"{User.__name__}.{cfg['role_field']} has no default, which a login in no "
                "mapped group falls back to.",
                id="pocketid.E004",
            )
        )
    return errors
