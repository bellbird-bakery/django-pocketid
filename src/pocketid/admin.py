"""The user admin's Pocket ID link: a field, a column and a filter.

Nothing is registered here. A project's ``UserAdmin`` subclass mixes in
``PocketIDUserAdminMixin`` and adds ``LINK_FIELDSET`` to its fieldsets and
add_fieldsets; this is the only place a link is set.
"""

from django import forms
from django.conf import settings
from django.contrib import admin

from . import links
from .models import ScimUser

LINK_FIELDSET = ("Passkey sign-in", {"fields": ("pocketid_uid",)})
MANAGED_HELP = "Managed in Pocket ID: change it there (disable someone there, too)."


class PocketIDLinkForm(forms.ModelForm):
    """A **Pocket ID user ID** field. Not a model field: the link is allauth's
    ``SocialAccount`` row, written by ``PocketIDUserAdminMixin.save_model``."""

    pocketid_uid = forms.CharField(
        label="Pocket ID user ID",
        required=False,
        strip=True,
        help_text="Copy the ID from this person's page in Pocket ID's admin. "
        "Clear it to remove the link.",
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["pocketid_uid"].initial = links.linked_uid(self.instance)
        if self.instance.pk and ScimUser.objects.filter(user=self.instance).exists():
            # Pocket ID provisions this login over SCIM and would put back
            # any change made here on its next sync (an unticked Active
            # included), so what it decides is locked: change it there.
            model = self.instance.__class__
            managed = [
                "pocketid_uid",
                model.USERNAME_FIELD,
                "first_name",
                "last_name",
                "email",
                "is_active",
            ]
            cfg = getattr(settings, "POCKETID_SCIM", None) or {}
            if cfg.get("role_field") and cfg.get("role_groups"):
                managed.append(cfg["role_field"])
            for name in managed:
                if name in self.fields:
                    self.fields[name].disabled = True
                    self.fields[name].help_text = MANAGED_HELP

    def clean_pocketid_uid(self):
        uid = self.cleaned_data["pocketid_uid"]
        links.check_link(self.instance, uid)
        return uid


_link_forms: dict[type, type] = {}


def with_link_field(form_class):
    """``form_class`` with the Pocket ID user ID field added."""
    if issubclass(form_class, PocketIDLinkForm):
        return form_class
    if form_class not in _link_forms:
        _link_forms[form_class] = type(
            form_class.__name__, (PocketIDLinkForm, form_class), {"__module__": __name__}
        )
    return _link_forms[form_class]


class PasskeyListFilter(admin.SimpleListFilter):
    title = "passkey"
    parameter_name = "passkey"

    def lookups(self, request, model_admin):
        return (("linked", "Linked"), ("unlinked", "Not linked"))

    def queryset(self, request, queryset):
        if self.value() == "linked":
            return queryset.filter(has_passkey=True)
        if self.value() == "unlinked":
            return queryset.filter(has_passkey=False)
        return queryset


class PocketIDUserAdminMixin:
    """For a ``UserAdmin``: list ``"passkey"`` in list_display and
    ``PasskeyListFilter`` in list_filter to see who is linked."""

    def get_form(self, request, obj=None, **kwargs):
        base = kwargs.get("form") or (self.add_form if obj is None else self.form)
        kwargs["form"] = with_link_field(base)
        return super().get_form(request, obj, **kwargs)

    def get_queryset(self, request):
        return links.with_passkey(super().get_queryset(request))

    @admin.display(boolean=True, description="Passkey", ordering="has_passkey")
    def passkey(self, obj):
        return obj.has_passkey

    def save_model(self, request, obj, form, change):
        # changeform_view runs this in a transaction, so the login and its
        # link are saved together or not at all.
        super().save_model(request, obj, form, change)
        if "pocketid_uid" in form.cleaned_data:
            links.set_link(obj, form.cleaned_data["pocketid_uid"])
