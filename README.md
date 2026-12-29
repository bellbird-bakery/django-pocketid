# django-pocketid

Passkey sign-in for Django apps through [Pocket ID](https://pocket-id.org),
an OIDC server that signs people in with passkeys, and optional provisioning
of logins and roles from Pocket ID over SCIM. Built on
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
- Behind Cloudflare Access the page is skipped and the sign-in starts by
  itself: see [Behind Cloudflare Access](#behind-cloudflare-access).
- Too many wrong passwords lock that username's password sign-in for a while:
  see [Password lockout](#password-lockout).
- Only the allauth views a sign-in passes through are routed: no sign-up,
  connections, password reset or change, email management or OIDC logout.
- `/admin/login/` sends an anonymous visit to the sign-in page.
- `manage.py disable_passwords` (dry run unless `--commit`) clears every
  password once every active login is linked.

## Install

```bash
uv add "django-pocketid @ https://github.com/bellbird-bakery/django-pocketid/releases/download/v0.2.0/django_pocketid-0.2.0-py3-none-any.whl"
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

## Behind Cloudflare Access

When Access also signs people in through Pocket ID, they would sign in twice:
to Access, then on the app's own page. So a visit that carries Access's
`Cf-Access-Jwt-Assertion` header goes straight to Pocket ID, which normally
still has its session from moments before and sends the person back signed in.
Pocket ID asks for the passkey again if that session has ended.

- It happens once per session. After signing out, a refused or abandoned
  sign-in, or a failure, the sign-in page shows as usual.
- When Pocket ID cannot be reached the page shows, so the password form (if
  on) still works.
- The header is only a hint. Pocket ID still decides who signs in, and only a
  linked identity gets in.
- A site that bypasses Access should get no header, but Cloudflare does not
  document that. If such a site has people with no Pocket ID identity, turn
  this off there.
- Someone with two logins is signed in to the one linked to Pocket ID. To use
  the other, they sign out and use the password form.

Set `POCKETID_AUTO_SIGN_IN = False` in settings.py to always show the page.

## Password lockout

After 5 wrong passwords for a username, its password sign-in is refused for 15
minutes, even with the right password. On by default; it needs `migrate` (one
table). To change the limits, or `None` to turn it off, in settings.py:

```python
PASSWORD_LOCKOUT = {"failures": 5, "minutes": 15}
```

- Signing in with a passkey is never affected, so locking someone's username
  on purpose does not keep them out. It does keep them off the password form:
  if that is your way in while Pocket ID is down, end the lock with
  `manage.py unlock_password_login <username>`.
- Unknown usernames lock too, so it does not show which exist.
- Usernames differing only in upper and lower case share a count, because
  allauth's backend signs in either spelling.
- The count is per username, not per address. Guesses spread over many
  usernames are for a rate limit in front of the app: a refused attempt is a
  429, a wrong password a 200.

## Provisioning from Pocket ID (SCIM)

Optional. Pocket ID (v3) can push its users and groups to an app over SCIM
2.0, so people are set up once, in Pocket ID, and each app follows: a person
added to the app's client groups gets a login (linked, so their passkey works
at once, with no password), disabling them in Pocket ID deactivates the login,
and moving them between groups changes their role.

Pocket ID calls the app directly over an internal network (a Docker network
or a tailnet), never the public site. The bearer token is the gate; the
endpoint also answers only on the hostnames in `POCKETID_SCIM_HOSTS` and
refuses requests carrying `X-Forwarded-For` (which Traefik, Cloudflare and
most proxies add), so the public site never serves it. A system check
refuses SCIM hosts missing from `ALLOWED_HOSTS`.

### settings.py

```python
POCKETID_SCIM = pocketid.scim_config(os.environ, role_field="role")  # your role field, if any
if POCKETID_SCIM:
    ALLOWED_HOSTS += POCKETID_SCIM["hosts"]
    # Pocket ID calls over plain http internally; match where you mount the routes.
    SECURE_REDIRECT_EXEMPT = [*globals().get("SECURE_REDIRECT_EXEMPT", []), r"^scim/"]
```

| Variable | |
|---|---|
| `POCKETID_SCIM_TOKEN` | The token set on the client's SCIM tab, 32+ characters. Blank: SCIM is off and its routes 404. |
| `POCKETID_SCIM_HOSTS` | The internal hostnames Pocket ID calls the app on, e.g. its Docker network alias. |
| `POCKETID_SCIM_ROLE_GROUPS` | `<group id>=<role>,...`, first match wins (list the senior role first). A login in no listed group gets the role field's default. Only with `role_field`. |

Groups are mapped by Pocket ID's group **id** (in the group's URL in Pocket
ID's admin), never by name, so renaming a group changes nobody's role.
Without `POCKETID_SCIM_ROLE_GROUPS` roles stay with the app's own admin and
SCIM only creates, links, updates and deactivates logins. After changing the
mapping, run `manage.py pocketid_scim_apply_roles`: Pocket ID only resends
what changed on its side, so existing members would otherwise keep their old
role until their groups next change.

### urls.py

```python
(path("scim/v2/", include("pocketid.scim.urls")),)
```

and `migrate` (the app adds two tables).

### In Pocket ID

1. Turn on **SCIM provisioning** (Administration → Configuration → Features).
2. **Restrict the app's client to its groups first.** This is required: a
   client with no group restriction sends **every** Pocket ID user, and each
   becomes an active login in the app.
3. On the client's SCIM tab set the endpoint
   (`http://<internal host>:<port>/scim/v2`) and the token, then **Sync now**.
   Pocket ID's log line `SCIM sync completed ... users_created=N` should match
   the number of people in the groups, and a second **Sync now** should show
   `users_updated=0`.

Pocket ID then syncs about five minutes after a change, and hourly.

On the first sync, a login already linked by hand takes its Pocket ID
username: anything that names logins by username (scripts, a service
account) may need updating.

### What it does

- **A login is found** by its Pocket ID link, else one is created with no
  usable password. An unlinked login with the same username is adopted
  (logged) only if it is **ordinary**: active, not staff or superuser, and
  holding the role field's default. Anything else, such as a leaver's
  deactivated login or an Admin, is refused until an admin links it by hand,
  so it is never handed to someone who happens to get the same username. An
  adopted login keeps its password until you clear passwords.
  An app whose ordinary logins are not all staff (customers sign in too)
  should pass `adopt_by_username=False` to `scim_config`: an unlinked login
  with the same username is then never taken over, and Pocket ID's user is
  refused until an admin links the login by hand or the usernames differ.
- **Pocket ID decides** username, first and last name, email and active, and
  a value that does not fit the app's field is refused rather than cut short.
  It never changes `is_superuser` or `is_staff`. A login linked by hand
  before SCIM, a superuser's included, takes its Pocket ID username on the
  first sync and is deactivated if removed from the client's groups: keep a
  break-glass way in that does not depend on Pocket ID.
- **Nothing is deleted.** Disabled or removed in Pocket ID, the login is
  deactivated and its sessions end on their next request; the link is kept,
  so the same person added back gets the same login.
- **Roles** are worked out from all of a login's groups after each change:
  the first mapped group's role, or the field's default in none. During a
  move Pocket ID may update the old group first, so someone can hold the
  default role for a moment, which errs toward less access.
- **The user admin** locks what Pocket ID decides on a provisioned login (its
  link, username, names, email, Active, and the role when it comes from
  groups): change them in Pocket ID, which would otherwise put them back on
  its next sync. Disable someone in Pocket ID, not by unticking Active.
- Only what Pocket ID uses is implemented: list (no filters), get, create,
  replace and delete for `/Users` and `/Groups`. No PATCH, bulk or schema
  discovery.
- A user model with further required or unique fields (a unique email, say)
  may refuse a login Pocket ID sends; that user's sync fails and is logged.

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
