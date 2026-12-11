"""Passkey sign-in for Django through Pocket ID.

Pocket ID proves who someone is; the app decides what they may do. A login is
linked to a Pocket ID identity by allauth's own ``SocialAccount`` row
(provider ``pocketid``, ``uid`` the issuer's subject id), set by hand in the
user admin. Signing in never creates a login, never creates or moves a link,
and never copies a claim (email, name, groups) onto a login.

A project wires it in with (see README.md):

- ``settings.py``: ``conf.INSTALLED_APPS`` (after the project's own apps, so
  their templates win), ``conf.MIDDLEWARE``, ``conf.AUTHENTICATION_BACKENDS``,
  ``PASSWORD_LOGIN_ENABLED`` and ``POCKETID`` from ``conf``'s parsers, and
  ``conf.allauth_settings(...)``;
- ``urls.py``: ``path("accounts/", include("pocketid.urls"))``;
- a ``pocketid/base.html`` template that extends the project's base page;
- the user admin: ``admin.PocketIDUserAdminMixin`` and ``admin.LINK_FIELDSET``;
- optionally, provisioning from Pocket ID: ``conf.scim_config(...)`` and
  ``path("scim/v2/", include("pocketid.scim.urls"))``.
"""
