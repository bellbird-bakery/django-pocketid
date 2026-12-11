from django.apps import AppConfig


class PocketIDConfig(AppConfig):
    name = "pocketid"
    default_auto_field = "django.db.models.BigAutoField"
    verbose_name = "Pocket ID sign-in"

    def ready(self):
        # Admin autodiscovery ran in django.contrib.admin's ready(), which comes
        # first in INSTALLED_APPS, so allauth's admin pages are registered by now.
        from allauth.account.decorators import secure_admin_login
        from django.contrib import admin

        from . import checks  # noqa: F401  (registers the SCIM settings check)
        from .links import unregister_allauth_admin

        unregister_allauth_admin(admin.site)
        # Admin has no sign-in form of its own: an anonymous visit goes to the
        # sign-in page (passkey, and the password form while it is on), and a
        # signed-in login that is not is_staff gets a 403.
        admin.site.login = secure_admin_login(admin.site.login)
