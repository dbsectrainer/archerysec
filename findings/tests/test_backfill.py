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
