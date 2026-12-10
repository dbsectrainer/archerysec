"""API v2 behavior, tenancy, scopes, and error-shape tests."""

import uuid
from datetime import timedelta
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from archeryapi.keys import create_api_key, hash_api_key
from archeryapi.models import OrgAPIKey
from findings.models import (AuditEvent, Engagement, Finding, FindingStatus,
                             ImportJob)
from findings.services import import_report
from user_management.models import Organization, UserProfile

FIXTURES = Path(__file__).parent / "fixtures"


class FindingsApiTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org_a = Organization.objects.get(pk=1)
        cls.org_b = Organization.objects.create(
            name="api-org-b", description="", logo="", contact="", address=""
        )
        cls.admin_a = UserProfile.objects.create_user(
            name="Admin A", email="api-admin-a@example.com", password="ApiTest!2345",
            role=1, organization=cls.org_a.id,
        )
        cls.analyst_a = UserProfile.objects.create_user(
            name="Analyst A", email="api-analyst-a@example.com", password="ApiTest!2345",
            role=2, organization=cls.org_a.id,
        )
        cls.viewer_a = UserProfile.objects.create_user(
            name="Viewer A", email="api-viewer-a@example.com", password="ApiTest!2345",
            role=3, organization=cls.org_a.id,
        )
        cls.admin_b = UserProfile.objects.create_user(
            name="Admin B", email="api-admin-b@example.com", password="ApiTest!2345",
            role=1, organization=cls.org_b.id,
        )
        cls.engagement_a = Engagement.objects.create(
            organization=cls.org_a, name="Client A engagement"
        )
        cls.engagement_b = Engagement.objects.create(
            organization=cls.org_b, name="Client B engagement"
        )
        cls.payload = (FIXTURES / "sarif" / "report.sarif").read_bytes()
        cls.import_result = import_report(
            cls.payload,
            importer_name="sarif",
            organization=cls.org_a,
            asset_identifier="api-asset",
            asset_name="API asset",
            asset_type="repository",
            engagement=cls.engagement_a,
            created_by=cls.admin_a,
            file_name="report.sarif",
            archive=False,
        )
        cls.finding = Finding.objects.get(organization=cls.org_a)

    def api_client(self, user):
        client = APIClient()
        client.force_authenticate(user=user)
        return client

    def test_findings_list_is_tenant_scoped(self):
        response = self.api_client(self.admin_a).get("/api/v2/findings/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["count"], 1)
        self.assertEqual(response.data["results"][0]["public_id"], str(self.finding.public_id))

        response = self.api_client(self.admin_b).get("/api/v2/findings/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["count"], 0)

    def test_foreign_finding_detail_is_404(self):
        response = self.api_client(self.admin_b).get(
            f"/api/v2/findings/{self.finding.public_id}/"
        )
        self.assertEqual(response.status_code, 404)

    def test_foreign_asset_and_scans_are_not_visible(self):
        self.assertEqual(
            self.api_client(self.admin_b).get("/api/v2/assets/").data["count"], 0
        )
        self.assertEqual(
            self.api_client(self.admin_b).get("/api/v2/scans/").data["count"], 0
        )
        self.assertEqual(
            self.api_client(self.admin_b).get("/api/v2/import-jobs/").data["count"], 0
        )

    def test_filters_and_search(self):
        response = self.api_client(self.admin_a).get(
            "/api/v2/findings/", {"severity": "critical", "search": "SQL"}
        )
        self.assertEqual(response.data["count"], 1)
        response = self.api_client(self.admin_a).get(
            "/api/v2/findings/", {"severity": "low"}
        )
        self.assertEqual(response.data["count"], 0)

    def test_patch_triage_fields(self):
        response = self.api_client(self.analyst_a).patch(
            f"/api/v2/findings/{self.finding.public_id}/",
            {"tags": ["reviewed"], "sla_due": (timezone.now() + timedelta(days=5)).isoformat()},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.tags, ["reviewed"])
        self.assertIsNotNone(self.finding.sla_due)

    def test_viewer_cannot_patch(self):
        response = self.api_client(self.viewer_a).patch(
            f"/api/v2/findings/{self.finding.public_id}/",
            {"tags": ["nope"]},
            format="json",
        )
        self.assertEqual(response.status_code, 403)

    def test_transition_action(self):
        response = self.api_client(self.analyst_a).post(
            f"/api/v2/findings/{self.finding.public_id}/transition/",
            {"status": "confirmed", "note": "validated"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, FindingStatus.CONFIRMED)

    def test_invalid_transition_has_consistent_error_shape(self):
        response = self.api_client(self.analyst_a).post(
            f"/api/v2/findings/{self.finding.public_id}/transition/",
            {"status": "not-a-status"},
            format="json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.data)
        self.assertEqual(response.data["error"]["code"], 400)

    def test_bulk_status(self):
        response = self.api_client(self.analyst_a).post(
            "/api/v2/findings/bulk-status/",
            {"ids": [str(self.finding.public_id)], "status": "false_positive"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["changed"], 1)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, FindingStatus.FALSE_POSITIVE)

    def test_notes_and_risk_acceptance(self):
        client = self.api_client(self.analyst_a)
        response = client.post(
            f"/api/v2/findings/{self.finding.public_id}/notes/",
            {"body": "looks valid"},
            format="json",
        )
        self.assertEqual(response.status_code, 201)
        response = client.post(
            f"/api/v2/findings/{self.finding.public_id}/risk-accept/",
            {"reason": "compensating control"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, FindingStatus.RISK_ACCEPTED)

    def test_import_endpoint(self):
        upload = SimpleUploadedFile(
            "report.sarif", self.payload, content_type="application/json"
        )
        response = self.api_client(self.analyst_a).post(
            "/api/v2/import/",
            {
                "file": upload,
                "importer": "sarif",
                "asset_identifier": "api-import-asset",
                "asset_name": "API import asset",
                "asset_type": "repository",
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data["total"], 1)
        self.assertEqual(response.data["created"], 1)

    def test_import_dry_run_does_not_write(self):
        before = Finding.objects.filter(organization=self.org_a).count()
        upload = SimpleUploadedFile(
            "report.sarif", self.payload, content_type="application/json"
        )
        response = self.api_client(self.analyst_a).post(
            "/api/v2/import/",
            {
                "file": upload,
                "importer": "sarif",
                "asset_identifier": "dry-run-asset",
                "dry_run": "true",
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data["created"], 1)
        self.assertEqual(
            Finding.objects.filter(organization=self.org_a).count(), before
        )

    def test_import_rejects_foreign_engagement(self):
        upload = SimpleUploadedFile(
            "report.sarif", self.payload, content_type="application/json"
        )
        response = self.api_client(self.admin_b).post(
            "/api/v2/import/",
            {
                "file": upload,
                "importer": "sarif",
                "asset_identifier": "b-asset",
                "engagement": str(self.engagement_a.public_id),
            },
            format="multipart",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.data)

    def test_importer_metadata_endpoint(self):
        response = self.api_client(self.admin_a).get("/api/v2/importers/")
        self.assertEqual(response.status_code, 200)
        names = {row["name"] for row in response.data["importers"]}
        self.assertEqual(len(names), 21)
        self.assertIn("sarif", names)

    def test_audit_events_are_admin_only_and_tenant_scoped(self):
        response = self.api_client(self.admin_a).get("/api/v2/audit-events/")
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(response.data["count"], 2)
        response = self.api_client(self.analyst_a).get("/api/v2/audit-events/")
        self.assertEqual(response.status_code, 403)
        response = self.api_client(self.admin_b).get("/api/v2/audit-events/")
        self.assertEqual(response.data["count"], 0)

    def test_webhook_endpoint_secret_is_write_only(self):
        client = self.api_client(self.admin_a)
        response = client.post(
            "/api/v2/webhooks/",
            {
                "url": "https://hooks.example.test/archerysec",
                "secret": "super-secret-value",
                "events": ["import.completed"],
            },
            format="json",
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertNotIn("secret", response.data)
        listing = client.get("/api/v2/webhooks/")
        self.assertEqual(listing.status_code, 200)
        self.assertNotIn("secret", listing.data["results"][0])
        # Other organizations cannot see or delete it.
        public_id = response.data["public_id"]
        self.assertEqual(
            self.api_client(self.admin_b).get("/api/v2/webhooks/").data["count"], 0
        )
        self.assertEqual(
            self.api_client(self.admin_b).delete(f"/api/v2/webhooks/{public_id}/").status_code,
            404,
        )

    def test_saved_filters_are_per_user(self):
        client = self.api_client(self.analyst_a)
        response = client.post(
            "/api/v2/saved-filters/",
            {"name": "critical open", "query": {"severity": "critical"}},
            format="json",
        )
        self.assertEqual(response.status_code, 201, response.data)
        self.assertEqual(
            client.get("/api/v2/saved-filters/").data["count"], 1
        )
        self.assertEqual(
            self.api_client(self.admin_a).get("/api/v2/saved-filters/").data["count"], 0
        )

    def test_api_key_scopes_and_expiry(self):
        read_key, raw_read_key = create_api_key(
            user=self.admin_a, name="read", scopes=["v2:read"]
        )
        anonymous = APIClient()
        response = anonymous.get(
            "/api/v2/findings/", HTTP_X_API_KEY=raw_read_key
        )
        self.assertEqual(response.status_code, 200)
        response = anonymous.post(
            f"/api/v2/findings/{self.finding.public_id}/transition/",
            {"status": "confirmed"},
            format="json",
            HTTP_X_API_KEY=raw_read_key,
        )
        self.assertEqual(response.status_code, 403)

        expired = OrgAPIKey.objects.create(
            api_key="",
            key_hash=hash_api_key("expired-raw-key"),
            prefix="expired-",
            name="expired",
            created_by=self.admin_a,
            organization=self.org_a,
            expires_at=timezone.now() - timedelta(minutes=1),
        )
        response = anonymous.get(
            "/api/v2/findings/", HTTP_X_API_KEY="expired-raw-key"
        )
        self.assertEqual(response.status_code, 403)

    def test_cross_tenant_finding_update_is_404(self):
        response = self.api_client(self.admin_b).patch(
            f"/api/v2/findings/{self.finding.public_id}/",
            {"tags": ["takeover"]},
            format="json",
        )
        self.assertEqual(response.status_code, 404)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.tags, [])


class OpenApiSchemaTest(TestCase):
    def test_schema_includes_v1_and_v2_and_excludes_ui(self):
        response = APIClient().get("/api/schema/?format=json")
        self.assertEqual(response.status_code, 200)
        paths = response.json()["paths"]
        self.assertIn("/api/v2/findings/", paths)
        self.assertIn("/api/v1/project-list/", paths)
        self.assertNotIn("/webscanners/list_scans/", paths)

    def test_swagger_ui_renders(self):
        response = APIClient().get("/api/v1/docs/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"swagger", response.content.lower())


class ImporterConformanceCommandTest(TestCase):
    def test_conformance_command_passes(self):
        import io

        from django.core.management import call_command

        out = io.StringIO()
        call_command("check_importers", json=True, stdout=out)
        payload = __import__("json").loads(out.getvalue())
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["successes"], 21)


class ApiKeyRotationTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)
        cls.admin = UserProfile.objects.create_user(
            name="Rotate", email="rotate@example.com", password="Rotate!2345",
            role=1, organization=cls.org.id,
        )

    def test_rotation_invalidates_the_old_key(self):
        key_object, old_raw = create_api_key(user=self.admin, name="rotate-me")
        client = APIClient()
        client.force_authenticate(user=self.admin)
        response = client.post(f"/api/access-key-rotate/{key_object.uu_id}/")
        self.assertEqual(response.status_code, 200)
        new_raw = response.data["api_key"]
        self.assertNotEqual(old_raw, new_raw)

        anonymous = APIClient()
        self.assertEqual(
            anonymous.get("/api/v2/findings/", HTTP_X_API_KEY=old_raw).status_code,
            403,
        )
        self.assertEqual(
            anonymous.get("/api/v2/findings/", HTTP_X_API_KEY=new_raw).status_code,
            200,
        )


class WebhookSsrfApiTest(TestCase):
    """Creating a webhook pointing at an internal address is rejected."""

    def test_internal_url_rejected_on_create(self):
        from findings.serializers import WebhookEndpointSerializer

        for url in ("http://169.254.169.254/x", "http://127.0.0.1/x", "file:///etc/passwd"):
            serializer = WebhookEndpointSerializer(
                data={"url": url, "secret": "s", "events": ["import.completed"]}
            )
            self.assertFalse(serializer.is_valid(), url)
            self.assertIn("url", serializer.errors)
