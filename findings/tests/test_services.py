"""Import, dedupe, lifecycle and webhook service tests."""

import hashlib
import hmac
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase, override_settings

from findings.importers.base import ImporterError
from findings.models import (Asset, AuditEvent, Finding, FindingNote,
                             FindingOccurrence, FindingStatus, ImportJob,
                             ImportStatus, Scan, Severity, WebhookDelivery,
                             WebhookEndpoint)
from findings.services import (add_note, bulk_transition_status, import_report,
                               risk_accept, transition_status)
from findings.webhooks import signature_for
from user_management.models import Organization, UserProfile

FIXTURES = Path(__file__).parent / "fixtures"


class FindingsServiceTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org_a = Organization.objects.get(pk=1)
        cls.org_b = Organization.objects.create(
            name="findings-org-b", description="", logo="", contact="", address=""
        )
        cls.user_a = UserProfile.objects.create_user(
            name="A", email="findings-a@example.com", password="Findings!2345",
            role=1, organization=cls.org_a.id,
        )
        cls.user_b = UserProfile.objects.create_user(
            name="B", email="findings-b@example.com", password="Findings!2345",
            role=1, organization=cls.org_b.id,
        )

    def payload(self):
        return (FIXTURES / "sarif" / "report.sarif").read_bytes()

    def import_sarif(self, **kwargs):
        defaults = dict(
            importer_name="sarif",
            organization=self.org_a,
            asset_identifier="app.py",
            asset_name="App",
            asset_type="repository",
            created_by=self.user_a,
            file_name="report.sarif",
        )
        defaults.update(kwargs)
        return import_report(self.payload(), **defaults)

    def test_import_creates_canonical_finding(self):
        result = self.import_sarif()
        self.assertEqual(result.status, ImportStatus.SUCCEEDED)
        self.assertEqual(result.total, 1)
        self.assertEqual(result.created, 1)
        self.assertEqual(result.occurrences, 1)
        finding = Finding.objects.get(organization=self.org_a)
        self.assertEqual(finding.severity, Severity.CRITICAL)  # 9.8
        self.assertEqual(finding.rule_id, "R1")
        self.assertEqual(finding.status, FindingStatus.OPEN)
        self.assertIsNotNone(finding.sla_due)
        self.assertEqual(Scan.objects.get(organization=self.org_a).metadata["findings"], 1)
        self.assertTrue(ImportJob.objects.get(organization=self.org_a).raw_report_path)
        self.assertTrue(AuditEvent.objects.filter(action="import.completed").exists())

    def test_reimport_is_idempotent_for_findings(self):
        self.import_sarif()
        second = self.import_sarif()
        self.assertEqual(second.created, 0)
        self.assertEqual(second.updated, 1)
        self.assertEqual(Finding.objects.filter(organization=self.org_a).count(), 1)
        # One finding, one occurrence per import scan.
        self.assertEqual(
            FindingOccurrence.objects.filter(organization=self.org_a).count(), 2
        )

    def test_dry_run_does_not_write(self):
        result = self.import_sarif(dry_run=True)
        self.assertTrue(result.dry_run)
        self.assertEqual(result.created, 1)
        self.assertFalse(Finding.objects.exists())
        self.assertFalse(ImportJob.objects.exists())
        self.assertFalse(Scan.objects.exists())

    def test_invalid_report_marks_job_failed(self):
        with self.assertRaises(ImporterError):
            import_report(
                b"not json",
                importer_name="sarif",
                organization=self.org_a,
                asset_identifier="app.py",
                created_by=self.user_a,
                file_name="bad.json",
            )
        job = ImportJob.objects.get(organization=self.org_a)
        self.assertEqual(job.status, ImportStatus.FAILED)
        self.assertTrue(job.errors)

    def test_imports_are_tenant_scoped(self):
        self.import_sarif()
        self.assertFalse(Finding.objects.for_organization(self.org_b).exists())
        self.assertFalse(Asset.objects.for_organization(self.org_b).exists())
        self.assertFalse(Scan.objects.for_organization(self.org_b).exists())

    def test_status_transition_writes_history_and_audit(self):
        self.import_sarif()
        finding = Finding.objects.get(organization=self.org_a)
        transition_status(finding, FindingStatus.CONFIRMED, actor=self.user_a, note="validated")
        finding.refresh_from_db()
        self.assertEqual(finding.status, FindingStatus.CONFIRMED)
        self.assertEqual(finding.status_history.count(), 1)
        self.assertTrue(
            AuditEvent.objects.filter(action="finding.status_changed").exists()
        )

    def test_invalid_transition_is_rejected(self):
        self.import_sarif()
        finding = Finding.objects.get(organization=self.org_a)
        transition_status(finding, FindingStatus.CONFIRMED, actor=self.user_a)
        with self.assertRaises(ValueError):
            transition_status(finding, FindingStatus.OPEN, actor=self.user_a)
        with self.assertRaises(ValueError):
            transition_status(finding, "not-a-status", actor=self.user_a)

    def test_risk_acceptance_sets_fields_and_status(self):
        self.import_sarif()
        finding = Finding.objects.get(organization=self.org_a)
        risk_accept(
            finding,
            actor=self.user_a,
            reason="Compensating control in place",
            until=None,
        )
        finding.refresh_from_db()
        self.assertEqual(finding.status, FindingStatus.RISK_ACCEPTED)
        self.assertEqual(finding.risk_accepted_by, self.user_a)
        self.assertTrue(finding.risk_acceptance_reason)

    def test_notes_and_bulk_transitions(self):
        self.import_sarif()
        finding = Finding.objects.get(organization=self.org_a)
        note = add_note(finding, "Investigating", author=self.user_a)
        self.assertEqual(FindingNote.objects.get(pk=note.pk).body, "Investigating")
        changed = bulk_transition_status(
            Finding.objects.for_organization(self.org_a),
            FindingStatus.FALSE_POSITIVE,
            actor=self.user_a,
        )
        self.assertEqual(changed, 1)

    @override_settings(FINDINGS_WEBHOOKS_ENABLED=True)
    def test_webhook_delivery_is_created_and_signed(self):
        WebhookEndpoint.objects.create(
            organization=self.org_a,
            url="https://hooks.example.test/archerysec",
            secret="top-secret",
            events=["import.completed"],
        )
        with patch("findings.tasks.deliver_webhook.delay") as delay:
            with self.captureOnCommitCallbacks(execute=True):
                self.import_sarif()
        delivery = WebhookDelivery.objects.get(organization=self.org_a)
        self.assertEqual(delivery.event, "import.completed")
        delay.assert_called_once_with(delivery.id)

        body = b'{"hello": "world"}'
        expected = "sha256=" + hmac.new(b"top-secret", body, hashlib.sha256).hexdigest()
        self.assertEqual(signature_for("top-secret", body), expected)
