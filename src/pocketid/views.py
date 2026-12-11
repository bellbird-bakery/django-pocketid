from django.conf import settings
from django.contrib.auth.views import LoginView
from django.http import HttpResponseNotAllowed


class SignInView(LoginView):
    """One sign-in page: the passkey button when Pocket ID is configured, and
    Django's username and password form while ``PASSWORD_LOGIN_ENABLED``.

    Both settings are read per request, so a test or a cutover changes the
    page without a reload.
    """

    template_name = "pocketid/login.html"

    def post(self, request, *args, **kwargs):
        if not settings.PASSWORD_LOGIN_ENABLED:
            return HttpResponseNotAllowed(["GET"])
        return super().post(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["password_login_enabled"] = settings.PASSWORD_LOGIN_ENABLED
        context["pocketid_enabled"] = bool(getattr(settings, "POCKETID", None))
        return context
