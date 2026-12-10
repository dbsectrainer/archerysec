"""Backfill and management-command tests."""

import io
import json
import uuid
from pathlib import Path

from django.core.management import call_command
from django.test import TestCase
from rest_framework.test import APIClient

from findings.models import Asset, Finding, FindingOccurrence, Scan
from networkscanners.models import NetworkScanDb, NetworkScanResultsDb
from projects.models import ProjectDb
from user_management.models import Organization, UserProfile
from webscanners.models import WebScanResultsDb, WebScansDb

FIXTURES = Path(__file__).parent / "fixtures"


class LegacyBackfillTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)
        cls.user = UserProfile.objects.create_user(
            name="Backfill", email="backfill@example.com", password="Backfill!2345",
            role=1, organization=cls.org.id,
        )
        cls.project = ProjectDb.objects.create(
            project_name="legacy", project_disc="", organization=cls.org
        )
        cls.web_scan_id = uuid.uuid4()
        WebScansDb.objects.create(
            scan_url="http://legacy.example",
            scan_id=cls.web_scan_id,
            scanner="Zap",
            project=cls.project,
            organization=cls.org,
        )
        cls.web_vuln = WebScanResultsDb.objects.create(
            vuln_id=uuid.uuid4(),
            scan_id=cls.web_scan_id,
            title="Legacy SQL injection",
            severity="High",
            url="http://legacy.example/a",
            description="legacy",
            solution="parameterize",
            vuln_status="Open",
            project=cls.project,
            organization=cls.org,
        )
        cls.net_scan_id = uuid.uuid4()
        NetworkScanDb.objects.create(
            scan_id=cls.net_scan_id,
            ip="10.0.0.9",
            scanner="Nmap",
            project=cls.project,
            organization=cls.org,
        )
        cls.net_vuln = NetworkScanResultsDb.objects.create(
            vuln_id=uuid.uuid4(),
            scan_id=cls.net_scan_id,
            title="Legacy TLS issue",
            severity="Medium",
            ip="10.0.0.9",
            port="443",
            description="legacy",
            solution="upgrade",
            vuln_status="Closed",
            project=cls.project,
            organization=cls.org,
        )

    def test_dry_run_does_not_write(self):
        out = io.StringIO()
        call_command(
            "backfill_findings", organization=self.org.id, dry_run=True, stdout=out
        )
        self.assertFalse(Finding.objects.exists())
        self.assertFalse(Scan.objects.exists())
        self.assertIn("DRY RUN", out.getvalue())

    def test_backfill_is_idempotent(self):
        out = io.StringIO()
        call_command("backfill_findings", organization=self.org.id, stdout=out)
        self.assertEqual(Finding.objects.count(), 2)
        self.assertEqual(Asset.objects.count(), 2)
        self.assertEqual(Scan.objects.count(), 2)
        self.assertEqual(FindingOccurrence.objects.count(), 2)
        first_ids = set(Finding.objects.values_list("id", flat=True))

        call_command("backfill_findings", organization=self.org.id, stdout=out)
        self.assertEqual(set(Finding.objects.values_list("id", flat=True)), first_ids)
        self.assertEqual(Scan.objects.count(), 2)
        self.assertEqual(FindingOccurrence.objects.count(), 2)

        web = Finding.objects.get(title="Legacy SQL injection")
        self.assertEqual(web.status, "open")
        self.assertEqual(web.severity, "high")
        net = Finding.objects.get(title="Legacy TLS issue")
        self.assertEqual(net.status, "fixed")

    def test_dry_run_counts_existing_findings_as_updates(self):
        call_command("backfill_findings", organization=self.org.id, stdout=io.StringIO())
        out = io.StringIO()
        call_command(
            "backfill_findings", organization=self.org.id, dry_run=True, stdout=out
        )
        self.assertIn("created=0", out.getvalue())
        self.assertIn("updated=2", out.getvalue())


class ImportCommandTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)

    def test_import_dry_run_json(self):
        out = io.StringIO()
        call_command(
            "import_report",
            file=str(FIXTURES / "sarif" / "report.sarif"),
            importer="sarif",
            organization=self.org.id,
            asset_identifier="cli-asset",
            dry_run=True,
            json=True,
            stdout=out,
        )
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["created"], 1)
        self.assertFalse(Finding.objects.exists())

    def test_import_command_persists(self):
        out = io.StringIO()
        call_command(
            "import_report",
            file=str(FIXTURES / "trivy" / "report.json"),
            importer="trivy",
            organization=self.org.id,
            asset_identifier="cli-image",
            asset_type="container",
            json=True,
            stdout=out,
        )
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["status"], "succeeded")
        self.assertEqual(Finding.objects.count(), 2)


class BackfillRollbackTest(LegacyBackfillTest):
    """Rollback removes only what the backfill created."""

    def _backfill(self):
        call_command("backfill_findings", "--organization", str(self.org.pk), stdout=io.StringIO())

    def _rollback(self, *extra):
        out = io.StringIO()
        call_command(
            "backfill_findings", "--organization", str(self.org.pk),
            "--rollback", "--json", *extra, stdout=out,
        )
        return json.loads(out.getvalue())

    def test_rollback_removes_everything_the_backfill_created(self):
        self._backfill()
        self.assertTrue(Finding.objects.filter(organization=self.org).exists())
        report = self._rollback()
        self.assertGreater(report["findings_deleted"], 0)
        self.assertEqual(Finding.objects.filter(organization=self.org).count(), 0)
        self.assertEqual(FindingOccurrence.objects.filter(organization=self.org).count(), 0)
        self.assertEqual(Scan.objects.filter(organization=self.org).count(), 0)
        self.assertEqual(Asset.objects.filter(organization=self.org).count(), 0)

    def test_rollback_dry_run_changes_nothing(self):
        self._backfill()
        before = Finding.objects.filter(organization=self.org).count()
        report = self._rollback("--dry-run")
        self.assertTrue(report["dry_run"])
        self.assertGreater(report["findings_deleted"], 0)
        self.assertEqual(Finding.objects.filter(organization=self.org).count(), before)

    def test_rollback_keeps_triaged_findings(self):
        from findings.services import add_note

        self._backfill()
        finding = Finding.objects.filter(organization=self.org).first()
        add_note(finding, "analyst looked at this", author=self.user)
        report = self._rollback()
        self.assertEqual(report["findings_kept_triaged"], 1)
        self.assertTrue(Finding.objects.filter(pk=finding.pk).exists())
        # The asset the kept finding points at must survive too.
        self.assertTrue(Asset.objects.filter(pk=finding.asset_id).exists())

    def test_rollback_keeps_preexisting_assets_and_foreign_org_data(self):
        other = Organization.objects.create(
            name="other-org", description="", logo="", contact="", address=""
        )
        preexisting = Asset.objects.create(
            organization=self.org, name="pre", asset_type="web",
            identifier="http://legacy.example",
        )
        self._backfill()
        other_scan = Scan.objects.create(
            organization=other, importer_name="legacy-backfill", external_id="web:x",
            scanner="web", scan_type="legacy",
        )
        # The backfill reused (did not create) the pre-existing asset.
        self.assertEqual(
            Finding.objects.filter(organization=self.org, asset=preexisting).exists(),
            True,
        )
        self._rollback()
        self.assertTrue(Asset.objects.filter(pk=preexisting.pk).exists())
        self.assertTrue(Scan.objects.filter(pk=other_scan.pk).exists())

    def test_rollback_is_idempotent(self):
        self._backfill()
        self._rollback()
        report = self._rollback()
        self.assertEqual(report["scans"], 0)
        self.assertEqual(report["findings_deleted"], 0)


class ScanUniquenessTest(LegacyBackfillTest):
    def test_duplicate_external_scan_id_is_rejected_but_blank_ids_are_not(self):
        from django.db import IntegrityError, transaction

        make = lambda ext: Scan.objects.create(  # noqa: E731
            organization=self.org, importer_name="legacy-backfill",
            external_id=ext, scanner="web", scan_type="legacy",
        )
        make("web:1")
        with self.assertRaises(IntegrityError), transaction.atomic():
            make("web:1")
        make("")
        make("")  # normal imports have no external id and may repeat
