"""Idempotently create the first administrator from environment variables.

No default password is ever used. The command refuses to run without
``DJANGO_ADMIN_EMAIL`` and ``DJANGO_ADMIN_PASSWORD``.
"""

import os

from django.core.management.base import BaseCommand, CommandError

from user_management.models import Organization, UserProfile, UserRoles


class Command(BaseCommand):
    help = "Create or update the bootstrap administrator from environment variables."

    def add_arguments(self, parser):
        parser.add_argument(
            "--email", default=os.getenv("DJANGO_ADMIN_EMAIL", "")
        )
        parser.add_argument(
            "--password", default=os.getenv("DJANGO_ADMIN_PASSWORD", "")
        )
        parser.add_argument(
            "--name", default=os.getenv("DJANGO_ADMIN_NAME", "ArcherySec Admin")
        )

    def handle(self, *args, **options):
        email = options["email"].strip().lower()
        password = options["password"]
        name = options["name"].strip() or "ArcherySec Admin"

        if not email or not password:
            raise CommandError(
                "DJANGO_ADMIN_EMAIL and DJANGO_ADMIN_PASSWORD are required"
            )
        if len(password) < 12:
            raise CommandError("DJANGO_ADMIN_PASSWORD must be at least 12 characters")

        organization, _ = Organization.objects.get_or_create(
            pk=1,
            defaults={
                "name": "default",
                "description": "Default Organization",
                "logo": "default_logo",
                "contact": "",
                "address": "default",
            },
        )
        role, _ = UserRoles.objects.get_or_create(
            pk=1,
            defaults={
                "role": "Admin",
                "description": "Admin can manage organization level site",
            },
        )

        user, created = UserProfile.objects.get_or_create(
            email=email,
            defaults={
                "name": name,
                "role": role,
                "organization": organization,
                "is_active": True,
            },
        )
        user.name = name
        user.role = role
        user.organization = organization
        user.is_active = True
        user.is_superuser = True
        user.is_staff = True
        user.set_password(password)
        user.save()

        self.stdout.write(
            self.style.SUCCESS(
                "%s administrator %s" % ("Created" if created else "Updated", email)
            )
        )
