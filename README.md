# django-pocketid

Passkey sign-in for Django apps through [Pocket ID](https://pocket-id.org),
an OIDC server that signs people in with passkeys. Built on
[django-allauth](https://allauth.org) in social-only mode.

**Pocket ID proves who someone is; your app decides what they may do.**

- A login is linked to a Pocket ID identity by its subject id (allauth's
  `SocialAccount`, provider `pocketid`), set by an admin in the user admin's
  **Pocket ID user ID** field.
- Signing in never creates a login, never creates or moves a link, and never
  copies a claim (email, name, groups) onto a login. Email never matches
  anyone.
- An unlinked identity, a request already signed in, and any process but a
  plain sign-in are refused with a 403 page that names no login.
- One sign-in page at `/accounts/login/`: a **Log in with a passkey** button
  (a POST, never a GET) when Pocket ID is configured, and Django's username and
  password form while `PASSWORD_LOGIN_ENABLED` is on.
- Only the allauth views a sign-in passes through are routed: no sign-up,
  connections, password reset or change, email management or OIDC logout.
- `/admin/login/` sends an anonymous visit to the sign-in page.
- `manage.py disable_passwords` (dry run unless `--commit`) clears every
  password once every active login is linked.

## Install

```bash
uv add "django-pocketid @ https://github.com/bellbird-bakery/django-pocketid/releases/download/v0.1.0/django_pocketid-0.1.0-py3-none-any.whl"
```

### settings.py

```python
import os

from pocketid import conf as pocketid

INSTALLED_APPS = [
    # ... django.contrib.*, then your own apps (so their templates win) ...
    *pocketid.INSTALLED_APPS,
]
MIDDLEWARE = [
    # ... Django's, ending with ...
    pocketid.MIDDLEWARE,
]
AUTHENTICATION_BACKENDS = pocketid.AUTHENTICATION_BACKENDS

PASSWORD_LOGIN_ENABLED = pocketid.password_login_enabled(
    os.environ, "MYAPP_PASSWORD_LOGIN", default=True
)
globals().update(
    pocketid.allauth_settings(
        pocketid.pocketid_config(
            os.environ,
            debug=DEBUG,
            password_login=PASSWORD_LOGIN_ENABLED,
            password_login_name="MYAPP_PASSWORD_LOGIN",
        ),
        debug=DEBUG,
    )
)

LOGIN_URL = "login"
```

`pocketid_config` reads `POCKETID_ISSUER`, `POCKETID_CLIENT_ID` and
`POCKETID_CLIENT_SECRET`: all three or none. With `DEBUG` off it requires an
`https` issuer, and refuses to start with neither Pocket ID nor password
login, since nobody could sign in.

### urls.py

```python
(path("accounts/", include("pocketid.urls")),)
```

### Templates

Every sign-in page extends `pocketid/base.html`, using the `title` and
`content` blocks. Override it in your project to put them inside your own
page:

```django
{# templates/pocketid/base.html #}
{% extends "base.html" %}
```

The pages use `class="sign-in"` on their card for styling.

### The user admin

```python
from django.contrib.auth.admin import UserAdmin
from pocketid.admin import LINK_FIELDSET, PasskeyListFilter, PocketIDUserAdminMixin


@admin.register(User)
class AppUserAdmin(PocketIDUserAdminMixin, UserAdmin):
    fieldsets = (*UserAdmin.fieldsets, LINK_FIELDSET)
    add_fieldsets = (*UserAdmin.add_fieldsets, LINK_FIELDSET)
    list_display = (*UserAdmin.list_display, "passkey")
    list_filter = (*UserAdmin.list_filter, PasskeyListFilter)
```

## The Pocket ID client

In Pocket ID's admin, per app and environment: a **confidential** OIDC
client with **PKCE**, one callback URL
`https://<host>/accounts/oidc/pocketid/login/callback/`, ideally restricted to
a user group for that app.

## Development

```bash
uv sync
uv run pytest
uv run ruff check && uv run ruff format --check
```

Releases: bump `version` in `pyproject.toml` and `CHANGELOG.md`, then push a
`vX.Y.Z` tag. The release workflow builds the wheel and attaches it to a
GitHub release.
