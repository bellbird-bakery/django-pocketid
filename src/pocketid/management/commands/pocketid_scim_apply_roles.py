from django.core.management.base import BaseCommand

from pocketid.scim import service


class Command(BaseCommand):
    help = (
        "Recompute every Pocket ID provisioned login's role from its groups. Run it after "
        "changing POCKETID_SCIM_ROLE_GROUPS: Pocket ID only resends what changed on its side."
    )

    def handle(self, *args, **options):
        if not service.manages_roles():
            self.stdout.write("Roles do not come from Pocket ID groups here: nothing to do.")
            return
        changed = service.apply_all_roles()
        self.stdout.write(self.style.SUCCESS(f"Recomputed roles: {changed} changed."))
