"""Import a scanner report from the command line."""

from __future__ import annotations

import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from findings.importers.base import ImporterError
from findings.importers.registry import get_importer, importer_metadata
from findings.models import Engagement
from findings.services import import_report
from user_management.models import Organization, UserProfile


class Command(BaseCommand):
    help = "Import a scanner report into the canonical findings model."

    def add_arguments(self, parser):
        parser.add_argument("--list-importers", action="store_true")
        parser.add_argument("--file", type=str)
        parser.add_argument("--importer", type=str)
        parser.add_argument("--organization", type=int)
        parser.add_argument("--asset-identifier", type=str)
        parser.add_argument("--asset-name", type=str, default="")
        parser.add_argument("--asset-type", type=str, default="other")
        parser.add_argument("--scanner", type=str, default="")
        parser.add_argument("--engagement", type=str, default="")
        parser.add_argument("--created-by", type=str, default="")
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument("--no-archive", action="store_true")
        parser.add_argument("--json", action="store_true")

    def handle(self, *args, **options):
        if options["list_importers"]:
            payload = importer_metadata()
            if options["json"]:
                self.stdout.write(json.dumps(payload, indent=2))
            else:
                for row in payload:
                    self.stdout.write(f"{row['name']:30s} {row['display_name']}")
            return

        for required in ("file", "importer", "organization", "asset_identifier"):
            if not options.get(required.replace("-", "_")):
                raise CommandError(f"--{required} is required")

        try:
            importer_cls = get_importer(options["importer"])
        except KeyError as exc:
            raise CommandError(str(exc)) from exc

        path = Path(options["file"])
        if not path.is_file():
            raise CommandError(f"file not found: {path}")

        try:
            organization = Organization.objects.get(pk=options["organization"])
        except Organization.DoesNotExist as exc:
            raise CommandError("organization not found") from exc

        engagement = None
        if options["engagement"]:
            engagement = Engagement.objects.for_organization(organization).filter(
                public_id=options["engagement"]
            ).first()
            if engagement is None:
                raise CommandError("engagement not found in this organization")

        created_by = None
        if options["created_by"]:
            created_by = UserProfile.objects.filter(
                email=options["created_by"], organization=organization
            ).first()
            if created_by is None:
                raise CommandError("created-by user not found in this organization")

        try:
            result = import_report(
                path.read_bytes(),
                importer_name=importer_cls.name,
                organization=organization,
                asset_identifier=options["asset_identifier"],
                asset_name=options["asset_name"],
                asset_type=options["asset_type"],
                scanner=options["scanner"],
                engagement=engagement,
                created_by=created_by,
                file_name=path.name,
                dry_run=options["dry_run"],
                archive=not options["no_archive"],
            )
        except (ImporterError, ValueError) as exc:
            raise CommandError(str(exc)) from exc

        data = result.as_dict()
        if options["json"]:
            self.stdout.write(json.dumps(data, indent=2))
        else:
            for key in ("status", "total", "created", "updated", "occurrences", "failed"):
                self.stdout.write(f"{key}: {data[key]}")
            if data["errors"]:
                self.stdout.write("errors:")
                for error in data["errors"]:
                    self.stdout.write(f"  - {error}")
