"""SSRF/target-policy and audit-foundation tests."""

import uuid

from django.test import SimpleTestCase, TestCase, override_settings

from common.validation import UnsafeTarget, validate_scan_target
from findings.models import AuditEvent
from projects.models import ProjectDb
from user_management.models import Organization, UserProfile
from rest_framework.test import APIClient


class TargetValidationTest(SimpleTestCase):
    def test_loopback_is_blocked(self):
        with self.assertRaises(UnsafeTarget):
            validate_scan_target("http://127.0.0.1:8080/")
        with self.assertRaises(UnsafeTarget):
            validate_scan_target("http://[::1]/")

    def test_private_networks_are_blocked(self):
        with self.assertRaises(UnsafeTarget):
            validate_scan_target("10.0.0.5")
        with self.assertRaises(UnsafeTarget):
            validate_scan_target("http://192.168.1.1/")

    def test_metadata_endpoint_is_always_blocked(self):
        with self.assertRaises(UnsafeTarget):
            validate_scan_target("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(UnsafeTarget):
            validate_scan_target("metadata.google.internal")

    def test_public_ip_is_allowed(self):
        self.assertEqual(validate_scan_target("http://93.184.216.34/"), "93.184.216.34")

    @override_settings(ARCHERYSEC_ALLOW_PRIVATE_TARGETS=True)
    def test_private_targets_can_be_enabled(self):
        self.assertEqual(validate_scan_target("http://10.0.0.5/"), "10.0.0.5")

    @override_settings(ARCHERYSEC_TARGET_ALLOWLIST=["10.0.0.0/24"])
    def test_allowlist_scopes_targets(self):
        self.assertEqual(validate_scan_target("http://10.0.0.5/"), "10.0.0.5")
        with self.assertRaises(UnsafeTarget):
            validate_scan_target("http://93.184.216.34/")


class ScanTargetApiTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)
        cls.admin = UserProfile.objects.create_user(
            name="SSRF", email="ssrf@example.com", password="Ssrf!2345",
            role=1, organization=cls.org.id,
        )
        cls.project = ProjectDb.objects.create(
            project_name="ssrf", project_disc="", organization=cls.org
        )

    def test_blocked_target_is_rejected_and_audited(self):
        client = APIClient()
        client.force_authenticate(user=self.admin)
        response = client.post(
            "/api/v1/zap-scan/",
            {"url": "http://127.0.0.1/internal", "project_id": str(self.project.uu_id)},
            format="json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertTrue(
            AuditEvent.objects.filter(action="scan.blocked", object_id="http://127.0.0.1/internal").exists()
        )


class AuthAuditTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)
        cls.user = UserProfile.objects.create_user(
            name="Audit", email="audit@example.com", password="Audit!2345",
            role=1, organization=cls.org.id,
        )

    def test_login_and_logout_emit_audit_events(self):
        client = self.client
        response = client.post(
            "/auth/auth/", {"username": "audit@example.com", "password": "Audit!2345"}
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(AuditEvent.objects.filter(action="auth.login").exists())
        client.get("/auth/logout/")
        self.assertTrue(AuditEvent.objects.filter(action="auth.logout").exists())
