"""The pause on password sign-in after too many wrong passwords."""

from datetime import timedelta

import pytest
from django.core.management import call_command
from django.utils import timezone

from pocketid import lockout
from pocketid.models import PasswordAttempts

pytestmark = pytest.mark.django_db

LOGIN = "/accounts/login/"


def attempt(client, password="wrong", username="staff"):
    return client.post(LOGIN, {"username": username, "password": password})


def lock(client, username="staff"):
    for _ in range(5):
        assert attempt(client, username=username).status_code == 200


def age(minutes):
    PasswordAttempts.objects.update(last_attempt_at=timezone.now() - timedelta(minutes=minutes))


def test_the_right_password_is_refused_once_locked(client, user, pocketid):
    lock(client)
    response = attempt(client, "pw")
    assert response.status_code == 429
    assert "Try again in 15 minutes, or log in with a passkey." in response.content.decode()
    assert "_auth_user_id" not in client.session


def test_without_pocket_id_the_message_offers_no_passkey(client, user, no_pocketid):
    lock(client)
    assert "passkey" not in attempt(client).content.decode()


def test_the_password_is_not_checked_while_locked(client, user, monkeypatch):
    lock(client)
    monkeypatch.setattr(
        "django.contrib.auth.forms.authenticate", lambda *a, **k: pytest.fail("checked")
    )
    assert attempt(client, "pw").status_code == 429


def test_the_last_allowed_attempt_can_succeed_and_clears_the_count(client, user):
    for _ in range(4):
        attempt(client)
    assert attempt(client, "pw").status_code == 302
    assert not PasswordAttempts.objects.exists()


def test_the_lock_ends(client, user):
    lock(client)
    age(14)
    assert attempt(client, "pw").status_code == 429
    age(15)
    assert attempt(client, "pw").status_code == 302


def test_attempts_while_locked_do_not_extend_it(client, user):
    lock(client)
    age(14)
    before = PasswordAttempts.objects.get().last_attempt_at
    attempt(client)
    assert PasswordAttempts.objects.get().last_attempt_at == before


def test_an_unknown_username_locks_the_same_way(client):
    lock(client, "nobody")
    assert attempt(client, username="nobody").status_code == 429


def test_other_usernames_are_not_affected(client, user, admin_user):
    lock(client)
    assert attempt(client, "pw", username="boss").status_code == 302


def test_changing_case_or_spacing_does_not_get_more_guesses(client, user):
    lock(client)
    assert attempt(client, username=" STAFF ").status_code == 429


def test_every_spelling_that_signs_in_shares_the_count(client, user):
    """allauth's backend ignores case, so each spelling is a guess at one login."""
    assert attempt(client, "pw", username="STAFF").status_code == 302
    client.logout()
    for spelling in ["staff", "Staff", "sTaff", "stAff", "STAFF"]:
        attempt(client, username=spelling)
    assert attempt(client, "pw").status_code == 429


def test_usernames_the_backends_tell_apart_do_not_share_a_count(client, django_user_model):
    for username in ["straße", "strasse"]:
        django_user_model.objects.create_user(username=username, password="pw")
    lock(client, "straße")
    assert attempt(client, "pw", username="strasse").status_code == 302


def test_the_username_is_not_stored(client):
    attempt(client, username="hunter2")
    assert "hunter2" not in str(PasswordAttempts.objects.values())


def test_an_incomplete_form_is_not_counted(client):
    attempt(client, password="")
    assert not PasswordAttempts.objects.exists()


def test_expired_counts_are_removed(client):
    attempt(client, username="one")
    age(15)
    attempt(client, username="two")
    assert PasswordAttempts.objects.count() == 1


def test_the_page_and_the_passkey_are_there_while_locked(client, user, pocketid):
    lock(client)
    response = client.get(LOGIN)
    assert response.status_code == 200
    assert "Log in with a passkey" in response.content.decode()


def test_the_limits_can_be_changed(client, user, settings):
    settings.PASSWORD_LOCKOUT = {"failures": 1, "minutes": 60}
    attempt(client)
    response = attempt(client, "pw")
    assert response.status_code == 429
    assert "60 minutes" in response.content.decode()


def test_it_can_be_turned_off(client, user, settings):
    settings.PASSWORD_LOCKOUT = None
    for _ in range(6):
        attempt(client)
    assert attempt(client, "pw").status_code == 302
    assert not PasswordAttempts.objects.exists()


def test_the_command_unlocks_a_username(client, user, capsys):
    lock(client)
    call_command("unlock_password_login", "Staff")
    assert "Cleared" in capsys.readouterr().out
    assert attempt(client, "pw").status_code == 302
    call_command("unlock_password_login", "staff")
    assert "No recent wrong passwords" in capsys.readouterr().out


@pytest.mark.parametrize("typed", [" staff ", "ｓｔａｆｆ", " ＳＴＡＦＦ "])
def test_the_command_reads_a_username_as_the_form_does(client, user, typed):
    lock(client, typed)
    call_command("unlock_password_login", typed)
    assert attempt(client, "pw").status_code == 302


def test_a_count_cleared_by_another_sign_in_is_not_a_lockout(monkeypatch):
    """A success elsewhere can delete the row between creating and counting."""
    real = PasswordAttempts.objects.bulk_create
    calls = []

    def cleared_once(*args, **kwargs):
        result = real(*args, **kwargs)
        calls.append(1)
        if len(calls) == 1:
            PasswordAttempts.objects.all().delete()
        return result

    monkeypatch.setattr(PasswordAttempts.objects, "bulk_create", cleared_once)
    assert lockout.start_attempt("x")
    assert len(calls) == 2
    assert PasswordAttempts.objects.get().count == 1


def test_attempts_are_counted_before_the_password_is_checked(client, user, monkeypatch):
    seen = []
    monkeypatch.setattr(
        "django.contrib.auth.forms.authenticate",
        lambda *a, **k: seen.append(PasswordAttempts.objects.get().count),
    )
    attempt(client)
    assert seen == [1]


def test_start_attempt_allows_exactly_the_limit():
    assert [lockout.start_attempt("x") for _ in range(7)] == [True] * 5 + [False] * 2
