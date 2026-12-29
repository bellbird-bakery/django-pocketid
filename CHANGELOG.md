# Changelog

## 0.5.0

- Password sign-in locks a username for 15 minutes after 5 wrong passwords
  (answered with a 429). Real or not, every username counts the same, and a
  passkey sign-in is never affected. `PASSWORD_LOCKOUT` changes the limits or
  turns it off, and `manage.py unlock_password_login <username>` ends a lock
  early. **Adds a table: run `migrate` before the new code serves a password
  sign-in.**

## 0.4.0

- One sign-in behind Cloudflare Access: a visit that came through Access skips
  the sign-in page and goes straight to Pocket ID, once per session. Signing
  out, a refused or abandoned sign-in, and Pocket ID being unreachable all
  still show the page. Nothing changes for a site that is not behind Access.
  `POCKETID_AUTO_SIGN_IN = False` turns it off.
- The "Login switched off" page links back to the sign-in page.

## 0.3.0

- `scim_config(..., adopt_by_username=False)` turns off SCIM's adoption of an
  unlinked login by username, for an app whose ordinary logins are not all
  staff (customers, say): a sync naming an existing unlinked login is refused
  (409) and the login is left untouched until an admin links it by hand. The
  default is unchanged.

## 0.2.0

- Provisioning from Pocket ID over SCIM 2.0 (`pocketid.scim`, off unless
  `POCKETID_SCIM_TOKEN` is set): Pocket ID creates, links, updates and
  deactivates logins, and optionally sets their role from its groups
  (`POCKETID_SCIM_ROLE_GROUPS`, by group id, the field's default in none;
  `pocketid_scim_apply_roles` after a mapping change). Answers only on
  internal hosts (`POCKETID_SCIM_HOSTS`) with a bearer token. Never deletes a
  login, adopts an existing login by username only when it is active,
  ordinary and at the default role, never changes `is_superuser` or
  `is_staff`, and refuses values too long rather than cutting them. Adds two
  tables: run `migrate`.
- The user admin locks what Pocket ID decides on a provisioned login (link,
  username, names, email, Active, and the role when it comes from groups),
  which Pocket ID would otherwise put back on its next sync.
- System checks refuse SCIM hosts missing from `ALLOWED_HOSTS` and a role
  mapping that names an unknown field or role.

## 0.1.0

- First release, lifted from Equip Guru's `src/pocketid/` app: passkey
  sign-in through Pocket ID with `django-allauth` (social-only, PKCE,
  `client_secret_basic`), one sign-in page with an optional username and
  password form, logins linked by hand to a Pocket ID user ID in the user
  admin, an unlinked identity refused, `disable_passwords` for the cutover,
  and only the allauth routes a sign-in passes through.
