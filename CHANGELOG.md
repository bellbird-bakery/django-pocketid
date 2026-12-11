# Changelog

## 0.2.0

- Provisioning from Pocket ID over SCIM 2.0 (`pocketid.scim`, off unless
  `POCKETID_SCIM_TOKEN` is set): Pocket ID creates, links, updates and
  deactivates logins, and optionally sets their role from its groups
  (`POCKETID_SCIM_ROLE_GROUPS`, by group id). Answers only on internal hosts
  (`POCKETID_SCIM_HOSTS`) with a bearer token. Never deletes a login, never
  takes over a superuser or staff login by username, never changes
  `is_superuser` or `is_staff`. Adds two tables: run `migrate`.
- The user admin locks what Pocket ID decides on a provisioned login (link,
  username, names, email, Active, and the role when it comes from groups),
  which Pocket ID would otherwise put back on its next sync.
- A system check refuses a role mapping that names an unknown field or role.

## 0.1.0

- First release, lifted from Equip Guru's `src/pocketid/` app: passkey
  sign-in through Pocket ID with `django-allauth` (social-only, PKCE,
  `client_secret_basic`), one sign-in page with an optional username and
  password form, logins linked by hand to a Pocket ID user ID in the user
  admin, an unlinked identity refused, `disable_passwords` for the cutover,
  and only the allauth routes a sign-in passes through.
