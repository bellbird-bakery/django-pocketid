from django.core.management.base import BaseCommand

from pocketid import lockout


class Command(BaseCommand):
    help = "Let a username try its password again now, after too many wrong ones."

    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, username, **options):
        username = lockout.as_submitted(username)
        if lockout.clear(username):
            self.stdout.write(self.style.SUCCESS(f"Cleared the wrong passwords for {username}."))
        else:
            self.stdout.write(f"No recent wrong passwords for {username}.")
