"""Backwards-compatible alias for ``bootstrap_admin``.

The old implementation used Django's built-in ``User`` model and a hard-coded
``admin`` password; both are unsafe with the custom user model.
"""

from django.core.management.base import BaseCommand

from .bootstrap_admin import Command as BootstrapAdminCommand


class Command(BaseCommand):
    help = "Deprecated alias for bootstrap_admin."

    def add_arguments(self, parser):
        BootstrapAdminCommand().add_arguments(parser)

    def handle(self, *args, **options):
        self.stderr.write("initadmin is deprecated; use bootstrap_admin")
        return BootstrapAdminCommand().handle(*args, **options)
