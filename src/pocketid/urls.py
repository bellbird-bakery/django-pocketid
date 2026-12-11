"""Everything under /accounts/, and nothing more.

Only the allauth views a Pocket ID sign-in passes through are routed, rather
than all of ``allauth.urls``: no sign-up, connections, password reset or
change, email management, or OIDC logout (signing out leaves the Pocket ID
session alone). Django's own password reset and change views are not routed
either. ``account_login`` and ``account_logout`` are allauth's names for the
same two pages, which its flows reverse.
"""

from allauth.account.views import account_inactive
from allauth.socialaccount.providers.openid_connect import views as oidc
from allauth.socialaccount.views import login_cancelled, login_error
from django.contrib.auth.views import LogoutView
from django.urls import path

from .views import SignInView

sign_in = SignInView.as_view()
sign_out = LogoutView.as_view()

urlpatterns = [
    path("login/", sign_in, name="login"),
    path("login/", sign_in, name="account_login"),
    path("logout/", sign_out, name="logout"),
    path("logout/", sign_out, name="account_logout"),
    path("inactive/", account_inactive, name="account_inactive"),
    path("3rdparty/login/cancelled/", login_cancelled, name="socialaccount_login_cancelled"),
    path("3rdparty/login/error/", login_error, name="socialaccount_login_error"),
    path("oidc/<str:provider_id>/login/", oidc.login, name="openid_connect_login"),
    path("oidc/<str:provider_id>/login/callback/", oidc.callback, name="openid_connect_callback"),
]
