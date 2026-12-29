import logging

import requests
from allauth.socialaccount.adapter import get_adapter
from allauth.socialaccount.providers.base import AuthProcess
from django.conf import settings
from django.contrib.auth.views import LoginView, LogoutView
from django.core.exceptions import NON_FIELD_ERRORS
from django.http import HttpResponseNotAllowed

from .conf import PROVIDER_ID
from .lockout import LOCKED, PasswordForm

logger = logging.getLogger(__name__)

# Cloudflare adds this to every request that signed in to Access. Its docs do
# not say it is never sent to a site that bypasses Access.
ACCESS_HEADER = "Cf-Access-Jwt-Assertion"
AUTO_SIGN_IN_DONE = "pocketid_auto_sign_in_done"


def behind_access(request):
    """Whether the visit came through Cloudflare Access.

    Only ever a hint to start a sign-in that Pocket ID then decides, so the
    token is not verified: forging it gains a redirect to Pocket ID.
    """
    return ACCESS_HEADER in request.headers


class SignInView(LoginView):
    """One sign-in page: the passkey button when Pocket ID is configured, and
    Django's username and password form while ``PASSWORD_LOGIN_ENABLED``.

    A visit that came through Cloudflare Access skips the page and goes
    straight to Pocket ID, once per session (``POCKETID_AUTO_SIGN_IN``).

    The settings are read per request, so a test or a cutover changes the
    page without a reload.
    """

    template_name = "pocketid/login.html"
    authentication_form = PasswordForm

    def get(self, request, *args, **kwargs):
        if self.should_auto_sign_in():
            # Before the attempt: whatever becomes of it, the next visit gets the page.
            request.session[AUTO_SIGN_IN_DONE] = True
            try:
                return (
                    get_adapter()
                    .get_provider(request, PROVIDER_ID)
                    .redirect(
                        request,
                        process=AuthProcess.LOGIN,
                        # Django's own check: empty unless next is on this site.
                        next_url=self.get_redirect_url() or None,
                    )
                )
            except (requests.RequestException, ValueError, KeyError) as exc:
                # Pocket ID is down or its discovery document unusable.
                logger.warning("Automatic Pocket ID sign-in not started: %r", exc)
        return super().get(request, *args, **kwargs)

    def should_auto_sign_in(self):
        """A GET that starts a sign-in can be triggered by another site, which
        is why the button POSTs. Here that is accepted: it can only sign a
        person in as themselves, and only to an app they are already let into.
        """
        request = self.request
        return (
            request.method == "GET"
            and getattr(settings, "POCKETID_AUTO_SIGN_IN", True)
            and bool(getattr(settings, "POCKETID", None))
            and behind_access(request)
            and not request.user.is_authenticated
            and not request.session.get(AUTO_SIGN_IN_DONE)
            # A person opening the page, not a frame, a script or a prefetch.
            and request.headers.get("Sec-Fetch-Dest", "document") == "document"
            and "Sec-Purpose" not in request.headers
        )

    def post(self, request, *args, **kwargs):
        if not settings.PASSWORD_LOGIN_ENABLED:
            return HttpResponseNotAllowed(["GET"])
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form):
        response = super().form_invalid(form)
        if form.has_error(NON_FIELD_ERRORS, LOCKED):
            response.status_code = 429
        return response

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["password_login_enabled"] = settings.PASSWORD_LOGIN_ENABLED
        context["pocketid_enabled"] = bool(getattr(settings, "POCKETID", None))
        return context


class SignOutView(LogoutView):
    """Django's, except that signing out is not undone by the automatic
    sign-in on the page it lands on."""

    def post(self, request, *args, **kwargs):
        response = super().post(request, *args, **kwargs)
        if behind_access(request):
            request.session[AUTO_SIGN_IN_DONE] = True
        return response
