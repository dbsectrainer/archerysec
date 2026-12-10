"""Backfill legacy scanner result tables into the canonical findings model."""

import json

from django.core.management.base import BaseCommand, CommandError

from findings.legacy_backfill import SOURCES, rollback_backfill, run_backfill
from user_management.models import Organization


class Command(BaseCommand):
    help = "Backfill legacy web/network/static/cloud/pentest/compliance rows."

    def add_arguments(self, parser):
        parser.add_argument("--organization", type=int, required=True)
        parser.add_argument(
            "--source",
            action="append",
            choices=[source.name for source in SOURCES],
            help="Limit to one or more legacy sources (default: all).",
        )
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument(
            "--rollback",
            action="store_true",
            help="Remove canonical rows created by a previous backfill "
            "(combine with --dry-run to preview).",
        )
        parser.add_argument("--limit", type=int, default=None)
        parser.add_argument("--json", action="store_true")

    def handle(self, *args, **options):
        try:
            organization = Organization.objects.get(pk=options["organization"])
        except Organization.DoesNotExist as exc:
            raise CommandError("organization not found") from exc

        if options["rollback"]:
            rollback = rollback_backfill(
                organization,
                sources=options["source"],
                dry_run=options["dry_run"],
            )
            data = rollback.as_dict()
            if options["json"]:
                self.stdout.write(json.dumps(data, indent=2))
                return
            mode = "ROLLBACK DRY RUN" if rollback.dry_run else "ROLLBACK"
            self.stdout.write(f"{mode} for organization {organization.pk}")
            for key, value in data.items():
                if key != "dry_run":
                    self.stdout.write(f"  {key}: {value}")
            return

        report = run_backfill(
            organization,
            sources=options["source"],
            dry_run=options["dry_run"],
            limit=options["limit"],
        )
        data = report.as_dict()
        if options["json"]:
            self.stdout.write(json.dumps(data, indent=2))
            return
        mode = "DRY RUN" if report.dry_run else "BACKFILL"
        self.stdout.write(f"{mode} for organization {organization.pk} ({organization.name})")
        for source, counts in data["per_source"].items():
            self.stdout.write(
                f"  {source:10s} created={counts['created']:5d} "
                f"updated={counts['updated']:5d} occurrences={counts['occurrences']:5d} "
                f"skipped={counts['skipped']:5d}"
            )
        self.stdout.write(
            f"Totals: created={data['created']} updated={data['updated']} "
            f"occurrences={data['occurrences']} skipped={data['skipped']} "
            f"errors={len(data['errors'])}"
        )
        for error in data["errors"][:20]:
            self.stdout.write(f"  error [{error['source']}]: {error['error']}")
