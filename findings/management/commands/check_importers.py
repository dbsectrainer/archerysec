"""Run every importer against its checked-in golden fixture."""

from __future__ import annotations

import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from findings.importers import IMPORTERS
from findings.importers.base import ImportContext


class Command(BaseCommand):
    help = "Conformance check: parse each importer's golden fixture."

    def add_arguments(self, parser):
        parser.add_argument("--json", action="store_true")
        parser.add_argument(
            "--min-rate",
            type=float,
            default=0.99,
            help="Minimum success rate (default 0.99).",
        )

    def handle(self, *args, **options):
        fixtures = Path(__file__).resolve().parents[2] / "tests" / "fixtures"
        if not fixtures.is_dir():
            raise CommandError(f"fixture directory not found: {fixtures}")

        rows = []
        successes = 0
        for importer_cls in IMPORTERS:
            directory = fixtures / importer_cls.name
            files = sorted(path for path in directory.iterdir() if path.is_file()) if directory.is_dir() else []
            if not files:
                rows.append(
                    {"importer": importer_cls.name, "status": "missing-fixture", "findings": 0}
                )
                continue
            try:
                payload = files[0].read_bytes()
                findings = list(
                    importer_cls().parse(
                        payload,
                        ImportContext(
                            organization_id=0,
                            scanner=importer_cls.scanner or importer_cls.name,
                            asset_identifier="conformance",
                            source_name=files[0].name,
                        ),
                    )
                )
                if not findings:
                    raise ValueError("no findings produced")
                successes += 1
                rows.append(
                    {
                        "importer": importer_cls.name,
                        "status": "ok",
                        "findings": len(findings),
                        "fixture": files[0].name,
                    }
                )
            except Exception as exc:
                rows.append(
                    {
                        "importer": importer_cls.name,
                        "status": "failed",
                        "findings": 0,
                        "error": str(exc),
                    }
                )

        total = len(IMPORTERS)
        rate = successes / total if total else 0
        result = {
            "total": total,
            "successes": successes,
            "success_rate": round(rate, 4),
            "min_rate": options["min_rate"],
            "passed": rate >= options["min_rate"],
            "importers": rows,
        }
        if options["json"]:
            self.stdout.write(json.dumps(result, indent=2))
        else:
            for row in rows:
                self.stdout.write(
                    f"{row['importer']:30s} {row['status']:16s} findings={row['findings']}"
                )
            self.stdout.write(
                f"Success rate: {successes}/{total} ({rate:.1%}); "
                f"minimum {options['min_rate']:.1%}"
            )
        if not result["passed"]:
            raise CommandError(
                f"importer conformance {rate:.1%} is below {options['min_rate']:.1%}"
            )
