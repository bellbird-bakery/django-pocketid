# Changelog

## 0.1.0

- First release, lifted from Equip Guru's `src/pocketid/` app: passkey
  sign-in through Pocket ID with `django-allauth` (social-only, PKCE,
  `client_secret_basic`), one sign-in page with an optional username and
  password form, logins linked by hand to a Pocket ID user ID in the user
  admin, an unlinked identity refused, `disable_passwords` for the cutover,
  and only the allauth routes a sign-in passes through.
