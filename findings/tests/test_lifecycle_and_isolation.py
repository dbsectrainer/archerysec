"""Risk-acceptance expiry, SLA recompute, assignee validation, v2 isolation."""

import uuid
from datetime import timedelta
from pathlib import Path

from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from findings.models import (Asset, AuditEvent, Engagement, Finding,
                             FindingStatus, SavedFilter, Severity)
from findings.services import SLA_DAYS, import_report, risk_accept
from findings.tasks import expire_risk_acceptances
from user_management.models import Organization, UserProfile

FIXTURES = Path(__file__).parent / "fixtures"


class LifecycleBase(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org_a = Organization.objects.get(pk=1)
        cls.org_b = Organization.objects.create(
            name="lifecycle-org-b", description="", logo="", contact="", address=""
        )
        cls.admin_a = UserProfile.objects.create_user(
            name="A", email="life-a@example.com", password="Life!23456789",
            role=1, organization=cls.org_a.id,
        )
        cls.admin_b = UserProfile.objects.create_user(
            name="B", email="life-b@example.com", password="Life!23456789",
            role=1, organization=cls.org_b.id,
        )
        cls.engagement_a = Engagement.objects.create(
            organization=cls.org_a, name="engagement-a"
        )
        import_report(
            (FIXTURES / "sarif" / "report.sarif").read_bytes(),
            importer_name="sarif", organization=cls.org_a,
            asset_identifier="life-asset", asset_name="Life", asset_type="repository",
            engagement=cls.engagement_a, created_by=cls.admin_a,
            file_name="report.sarif", archive=False,
        )
        cls.finding = Finding.objects.get(organization=cls.org_a)
        cls.asset = Asset.objects.get(organization=cls.org_a)

    def api(self, user):
        client = APIClient()
        client.force_authenticate(user=user)
        return client


class RiskExpiryTest(LifecycleBase):
    def test_expired_acceptance_is_reopened_with_history_and_audit(self):
        risk_accept(
            self.finding, actor=self.admin_a, reason="temporary",
            until=timezone.now() + timedelta(days=1),
        )
        Finding.objects.filter(pk=self.finding.pk).update(
            risk_accepted_until=timezone.now() - timedelta(minutes=1)
        )
        result = expire_risk_acceptances()
        self.assertEqual(result["reopened"], 1)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, FindingStatus.OPEN)
        last = self.finding.status_history.order_by("-id").first()
        self.assertEqual(last.to_status, FindingStatus.OPEN)
        self.assertIn("expired", last.note)
        self.assertTrue(
            AuditEvent.objects.filter(
                action="finding.status_changed", object_id=str(self.finding.public_id)
            ).exists()
        )

    def test_unexpired_and_permanent_acceptances_are_left_alone(self):
        risk_accept(self.finding, actor=self.admin_a, reason="permanent", until=None)
        self.assertEqual(expire_risk_acceptances()["reopened"], 0)
        Finding.objects.filter(pk=self.finding.pk).update(
            risk_accepted_until=timezone.now() + timedelta(days=5)
        )
        self.assertEqual(expire_risk_acceptances()["reopened"], 0)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, FindingStatus.RISK_ACCEPTED)

    def test_api_accepts_timezone_aware_expiry(self):
        response = self.api(self.admin_a).post(
            f"/api/v2/findings/{self.finding.public_id}/risk-accept/",
            {"reason": "tz test", "until": "2099-01-01T00:00:00Z"},
            format="json",
        )
        self.assertEqual(response.status_code, 200, response.data)

    def test_beat_schedule_registers_the_expiry_task(self):
        from django.conf import settings

        task = settings.CELERY_BEAT_SCHEDULE["expire-risk-acceptances"]["task"]
        self.assertEqual(task, "findings.tasks.expire_risk_acceptances")


class SlaRecomputeTest(LifecycleBase):
    def test_severity_upgrade_recomputes_automatic_sla(self):
        Finding.objects.filter(pk=self.finding.pk).update(
            severity=Severity.MEDIUM,
            sla_due=self.finding.first_seen + timedelta(days=SLA_DAYS[Severity.MEDIUM]),
        )
        # Reimport the same (critical) report: severity upgrades Medium -> Critical.
        import_report(
            (FIXTURES / "sarif" / "report.sarif").read_bytes(),
            importer_name="sarif", organization=self.org_a,
            asset_identifier="life-asset", asset_name="Life", asset_type="repository",
            created_by=self.admin_a, file_name="report.sarif", archive=False,
        )
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.severity, Severity.CRITICAL)
        self.assertEqual(
            self.finding.sla_due,
            self.finding.first_seen + timedelta(days=SLA_DAYS[Severity.CRITICAL]),
        )

    def test_manually_set_sla_is_preserved_on_upgrade(self):
        manual = timezone.now() + timedelta(days=400)
        Finding.objects.filter(pk=self.finding.pk).update(
            severity=Severity.MEDIUM, sla_due=manual
        )
        import_report(
            (FIXTURES / "sarif" / "report.sarif").read_bytes(),
            importer_name="sarif", organization=self.org_a,
            asset_identifier="life-asset", asset_name="Life", asset_type="repository",
            created_by=self.admin_a, file_name="report.sarif", archive=False,
        )
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.sla_due, manual)


class AssigneeValidationTest(LifecycleBase):
    def _patch(self, user, assignee):
        return self.api(user).patch(
            f"/api/v2/findings/{self.finding.public_id}/",
            {"assignee": str(assignee)}, format="json",
        )

    def test_unknown_assignee_is_400_not_500(self):
        self.assertEqual(self._patch(self.admin_a, uuid.uuid4()).status_code, 400)

    def test_assignee_from_another_organization_is_400(self):
        self.assertEqual(self._patch(self.admin_a, self.admin_b.uu_id).status_code, 400)

    def test_assignee_in_same_organization_is_accepted(self):
        self.assertEqual(self._patch(self.admin_a, self.admin_a.uu_id).status_code, 200)


class V2CrossTenantTest(LifecycleBase):
    """Org B must not read or mutate org A objects through any v2 action."""

    def setUp(self):
        self.b = self.api(self.admin_b)

    def test_transition_notes_risk_accept_404(self):
        base = f"/api/v2/findings/{self.finding.public_id}"
        self.assertEqual(
            self.b.post(f"{base}/transition/", {"status": "confirmed"}, format="json").status_code, 404
        )
        self.assertEqual(self.b.get(f"{base}/notes/").status_code, 404)
        self.assertEqual(
            self.b.post(f"{base}/notes/", {"body": "x"}, format="json").status_code, 404
        )
        self.assertEqual(
            self.b.post(f"{base}/risk-accept/", {"reason": "x"}, format="json").status_code, 404
        )
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, FindingStatus.OPEN)
        self.assertEqual(self.finding.notes.count(), 0)

    def test_bulk_status_ignores_foreign_ids(self):
        response = self.b.post(
            "/api/v2/findings/bulk-status/",
            {"ids": [str(self.finding.public_id)], "status": "false_positive"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["changed"], 0)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, FindingStatus.OPEN)

    def test_asset_and_engagement_detail_404(self):
        self.assertEqual(self.b.get(f"/api/v2/assets/{self.asset.public_id}/").status_code, 404)
        self.assertEqual(
            self.b.get(f"/api/v2/engagements/{self.engagement_a.public_id}/").status_code, 404
        )
        self.assertEqual(
            self.b.patch(
                f"/api/v2/assets/{self.asset.public_id}/", {"name": "pwn"}, format="json"
            ).status_code,
            404,
        )

    def test_shared_saved_filter_does_not_cross_organizations(self):
        SavedFilter.objects.create(
            organization=self.org_a, owner=self.admin_a, name="shared",
            query={"severity": "high"}, is_shared=True,
        )
        self.assertEqual(self.b.get("/api/v2/saved-filters/").data["count"], 0)

    def test_import_into_foreign_engagement_is_rejected(self):
        from django.core.files.uploadedfile import SimpleUploadedFile

        response = self.b.post(
            "/api/v2/import/",
            {
                "importer": "sarif",
                "engagement": str(self.engagement_a.public_id),
                "asset_identifier": "x",
                "file": SimpleUploadedFile(
                    "r.sarif", (FIXTURES / "sarif" / "report.sarif").read_bytes()
                ),
            },
            format="multipart",
        )
        self.assertIn(response.status_code, (400, 404))
        self.assertEqual(Finding.objects.filter(organization=self.org_b).count(), 0)
