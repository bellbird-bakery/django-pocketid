from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import checks


@checks.register()
def check_scim_roles(app_configs, **kwargs):
    """POCKETID_SCIM's role mapping must name a real field and real roles."""
    cfg = getattr(settings, "POCKETID_SCIM", None)
    if not cfg or not cfg.get("role_field"):
        return []
    User = get_user_model()
    try:
        field = User._meta.get_field(cfg["role_field"])
    except Exception:
        return [
            checks.Error(
                f"POCKETID_SCIM role_field {cfg['role_field']!r} is not a field of "
                f"{User.__name__}.",
                id="pocketid.E001",
            )
        ]
    allowed = {str(value) for value, _ in field.flatchoices} if field.choices else None
    return [
        checks.Error(
            f"POCKETID_SCIM_ROLE_GROUPS maps a group to {role!r}, which is not a "
            f"{cfg['role_field']} of {User.__name__}.",
            id="pocketid.E002",
        )
        for _, role in cfg["role_groups"]
        if allowed is not None and role not in allowed
    ]
