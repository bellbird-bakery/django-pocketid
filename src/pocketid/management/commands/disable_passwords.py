from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from pocketid import links


class Command(BaseCommand):
    help = (
        "Cutover to passkey-only sign-in: set an unusable password on every login, so no "
        "dormant password comes alive if password login is switched back on. Refuses "
        "while any active login has no Pocket ID link. Changing a password ends that "
        "login's sessions, so everyone signs in again once. Dry run unless --commit."
    )

    def add_arguments(self, parser):
        parser.add_argument("--commit", action="store_true", help="Write the changes.")

    def handle(self, *args, commit, **options):
        # The check and the write share one transaction, with every login
        # locked, so a link removed or a login added mid-run cannot slip past
        # the refusal.
        with transaction.atomic():
            users = get_user_model().objects.order_by(get_user_model().USERNAME_FIELD)
            if commit:
                users = users.select_for_update()
            self._handle(links.with_passkey(users), commit=commit)

    def _handle(self, users, *, commit):
        with_password = [u for u in users if u.has_usable_password()]
        unlinked = [u for u in users if u.is_active and not u.has_passkey]

        self.stdout.write(f"{len(with_password)} logins with a usable password:")
        for user in with_password:
            self.stdout.write(f"  {user.get_username()}")
        self.stdout.write(f"{len(unlinked)} active logins with no Pocket ID link:")
        for user in unlinked:
            self.stdout.write(f"  {user.get_username()}")

        if not commit:
            self.stdout.write("Dry run — nothing written.")
            return
        if unlinked:
            raise CommandError(
                "Refusing: link every active login to Pocket ID first, or they could not "
                "sign in: " + ", ".join(u.get_username() for u in unlinked)
            )
        for user in with_password:
            user.set_unusable_password()
            user.save(update_fields=["password"])
        self.stdout.write(
            self.style.SUCCESS(f"Disabled {len(with_password)} passwords. No login has one now.")
        )
