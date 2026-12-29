"""What Pocket ID has provisioned through SCIM (``pocketid.scim``), and recent
wrong passwords (``pocketid.lockout``).

A login's link to its Pocket ID identity stays allauth's ``SocialAccount``;
the SCIM rows record that Pocket ID manages the login, and the groups it puts
people in, which decide their role when the project maps groups to roles.
"""

from django.conf import settings
from django.db import models


class ScimUser(models.Model):
    """A login provisioned by Pocket ID. Its SCIM ``id`` is the login's pk."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="pocketid_scim"
    )
    # Pocket ID's user id: the same value as the login's SocialAccount uid.
    external_id = models.CharField(max_length=255, unique=True)
    # Pocket ID's display name, which a login has no field for, kept so the
    # app returns what it was sent and Pocket ID does not resend it hourly.
    display_name = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Pocket ID provisioned login"

    def __str__(self):
        return f"{self.user} ({self.external_id})"


class ScimGroup(models.Model):
    """A Pocket ID group pushed through SCIM, with its members.

    Projects map groups to roles by ``external_id`` (Pocket ID's group id),
    never by name, so renaming a group in Pocket ID changes nobody's role.
    """

    external_id = models.CharField(max_length=255, unique=True)
    display_name = models.CharField(max_length=255)
    members = models.ManyToManyField(
        settings.AUTH_USER_MODEL, blank=True, related_name="pocketid_scim_groups"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Pocket ID group"

    def __str__(self):
        return self.display_name


class PasswordAttempts(models.Model):
    """Recent wrong passwords for one username, real or not (``lockout``)."""

    key = models.CharField(max_length=64, unique=True)  # a keyed hash of the username
    count = models.PositiveIntegerField(default=0)
    last_attempt_at = models.DateTimeField(db_index=True)

    class Meta:
        verbose_name = "password attempts"
        verbose_name_plural = "password attempts"

    def __str__(self):
        return f"{self.count} since {self.last_attempt_at}"
