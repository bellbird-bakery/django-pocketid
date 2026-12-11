"""Pocket ID joins ``/Users`` onto the endpoint with no trailing slash; both
forms are accepted so APPEND_SLASH never redirects a PUT or DELETE."""

from django.urls import re_path

from . import views

app_name = "pocketid_scim"

urlpatterns = [
    re_path(r"^Users/?$", views.users, name="users"),
    re_path(r"^Users/(?P<pk>[^/]+)/?$", views.user, name="user"),
    re_path(r"^Groups/?$", views.groups, name="groups"),
    re_path(r"^Groups/(?P<pk>[^/]+)/?$", views.group, name="group"),
]
