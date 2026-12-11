"""allauth adapters: no sign-up, and only an identity an admin has linked."""

import logging

from allauth.account.adapter import DefaultAccountAdapter
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from allauth.socialaccount.providers.base import AuthProcess
from django.shortcuts import render

logger = logging.getLogger(__name__)


class AccountAdapter(DefaultAccountAdapter):
    def is_open_for_signup(self, request):
        return False


class SocialAccountAdapter(DefaultSocialAccountAdapter):
    def is_open_for_signup(self, request, sociallogin):
        return False

    def pre_social_login(self, request, sociallogin):
        """Let through only an identity an admin has already linked.

        allauth has looked the identity up by provider and subject id (never
        by email: SOCIALACCOUNT_EMAIL_AUTHENTICATION is off) before this runs.
        Anything else is refused here, before allauth could sign up, connect
        or redirect: an identity with no link, a request already signed in,
        and any process but a plain sign-in.
        """
        if (
            sociallogin.is_existing
            and not request.user.is_authenticated
            and sociallogin.state.get("process", AuthProcess.LOGIN) == AuthProcess.LOGIN
        ):
            return
        logger.warning("Pocket ID sign-in refused: sub=%s", sociallogin.account.uid)
        raise ImmediateHttpResponse(render(request, "pocketid/refused.html", status=403))

    def on_authentication_error(
        self, request, provider, error=None, exception=None, extra_context=None
    ):
        logger.warning(
            "Pocket ID sign-in failed: provider=%s error=%s exception=%r",
            getattr(provider, "id", provider),
            error,
            exception,
        )
        return super().on_authentication_error(
            request, provider, error=error, exception=exception, extra_context=extra_context
        )
