"""A pause on password sign-in after too many wrong passwords.

Counted per username, in the database: Django's default cache is per process,
so each worker would keep its own count. Every username counts, real or not,
so the lockout does not reveal which exist. A passkey sign-in is never
affected, so locking someone else's username does not keep them out.
"""

import logging
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.forms import AuthenticationForm
from django.core.exceptions import ValidationError
from django.db.models import F
from django.utils import timezone
from django.utils.crypto import salted_hmac

from .models import PasswordAttempts

logger = logging.getLogger(__name__)

DEFAULT = {"failures": 5, "minutes": 15}
LOCKED = "password_locked"


def policy():
    """The PASSWORD_LOCKOUT setting, read per request; None is off."""
    return getattr(settings, "PASSWORD_LOCKOUT", DEFAULT)


def _key(username):
    # Hashed: people do type their password into the username field.
    return salted_hmac("pocketid.lockout", username.casefold(), algorithm="sha256").hexdigest()


def start_attempt(username):
    """Count an attempt before its password is checked; False when locked.

    Counting first, in one conditional UPDATE, is what stops a burst of
    parallel guesses all being checked before any of them is counted.
    Attempts while locked are not counted, so they do not extend the lock.
    """
    limits = policy()
    now = timezone.now()
    # Forgets expired counts, this username's included, and keeps the table small.
    PasswordAttempts.objects.filter(
        last_attempt_at__lte=now - timedelta(minutes=limits["minutes"])
    ).delete()
    row, _ = PasswordAttempts.objects.get_or_create(
        key=_key(username), defaults={"last_attempt_at": now}
    )
    return bool(
        PasswordAttempts.objects.filter(pk=row.pk, count__lt=limits["failures"]).update(
            count=F("count") + 1, last_attempt_at=now
        )
    )


def clear(username):
    """Forget a username's wrong passwords. True if there were any."""
    return bool(PasswordAttempts.objects.filter(key=_key(username)).delete()[0])


class PasswordForm(AuthenticationForm):
    """Django's sign-in form, with the lockout around its password check."""

    def clean(self):
        username = self.cleaned_data.get("username")
        limits = policy()
        if not limits or not username or not self.cleaned_data.get("password"):
            return super().clean()
        if not start_attempt(username):
            # Not the username: it may be a mistyped password.
            logger.warning("Password sign-in refused: too many wrong passwords for a username.")
            message = f"Too many wrong passwords. Try again in {limits['minutes']} minutes"
            if getattr(settings, "POCKETID", None):
                message += ", or log in with a passkey"
            raise ValidationError(f"{message}.", code=LOCKED)
        cleaned_data = super().clean()  # raises on a wrong password
        clear(username)
        return cleaned_data
