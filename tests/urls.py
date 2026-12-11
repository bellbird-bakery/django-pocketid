from django.contrib import admin
from django.urls import include, path

from tests.testapp.views import home

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/", include("pocketid.urls")),
    path("scim/v2/", include("pocketid.scim.urls")),
    path("", home, name="home"),
]
