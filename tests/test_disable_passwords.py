"""disable_passwords: the cutover to passkey-only sign-in."""

import pytest
from django.core.management import CommandError, call_command

from pocketid import links

pytestmark = pytest.mark.django_db


def test_dry_run_lists_and_writes_nothing(user, capsys):
    call_command("disable_passwords")
    out = capsys.readouterr().out
    assert "Dry run" in out
    assert "staff" in out
    user.refresh_from_db()
    assert user.has_usable_password()


def test_commit_refuses_while_an_active_login_is_unlinked(user, admin_user):
    links.set_link(user, "sub-1")
    with pytest.raises(CommandError, match="boss"):
        call_command("disable_passwords", "--commit")
    user.refresh_from_db()
    assert user.has_usable_password()


def test_commit_disables_every_password_once_all_are_linked(user, admin_user):
    links.set_link(user, "sub-1")
    links.set_link(admin_user, "sub-2")
    call_command("disable_passwords", "--commit")
    for login in (user, admin_user):
        login.refresh_from_db()
        assert not login.has_usable_password()


def test_an_inactive_unlinked_login_does_not_block_the_cutover(user, admin_user):
    links.set_link(user, "sub-1")
    admin_user.is_active = False
    admin_user.save()
    call_command("disable_passwords", "--commit")
    admin_user.refresh_from_db()
    assert not admin_user.has_usable_password()
