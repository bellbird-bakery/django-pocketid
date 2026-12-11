from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from pocketid.admin import LINK_FIELDSET, PasskeyListFilter, PocketIDUserAdminMixin

from .models import User


@admin.register(User)
class AppUserAdmin(PocketIDUserAdminMixin, UserAdmin):
    fieldsets = (*UserAdmin.fieldsets, ("Role", {"fields": ("role",)}), LINK_FIELDSET)
    add_fieldsets = (*UserAdmin.add_fieldsets, ("Role", {"fields": ("role",)}), LINK_FIELDSET)
    list_display = ("username", "email", "role", "passkey", "is_active")
    list_filter = ("role", "is_active", PasskeyListFilter)
