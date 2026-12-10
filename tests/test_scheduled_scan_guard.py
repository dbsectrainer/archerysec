"""Scheduled scans must pass the same SSRF target policy as interactive ones."""

from unittest import mock

from django.db import connection
from django.test import TestCase

from common.tasks import run_network_scheduled_scan, run_web_scheduled_scan
from findings.models import AuditEvent, WebhookEndpoint
from networkscanners.models import TaskScheduleDb
from projects.models import ProjectDb
from user_management.models import Organization, UserProfile
from webscanners.models import task_schedule_db


class ScheduledScanGuardTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)
        cls.user = UserProfile.objects.create_user(
            name="S", email="sched-guard@example.com", password="Sched!2345678",
            role=1, organization=cls.org.id,
        )
        cls.project = ProjectDb.objects.create(
            project_name="p", project_disc="", organization=cls.org
        )

    def _web(self, target):
        return task_schedule_db.objects.create(
            target=target, scanner="zap_scan", project=self.project,
            organization=self.org, created_by=self.user,
        )

    def _net(self, target):
        return TaskScheduleDb.objects.create(
            target=target, scanner="open_vas", project_id=str(self.project.uu_id),
            organization=self.org, created_by=self.user,
        )

    def test_web_schedule_to_metadata_address_is_blocked(self):
        schedule = self._web("http://169.254.169.254/latest")
        with mock.patch("webscanners.zapscanner.views.launch_zap_scan") as launch:
            result = run_web_scheduled_scan.run(schedule.pk)
        self.assertEqual(result["status"], "blocked")
        launch.assert_not_called()
        self.assertTrue(
            AuditEvent.objects.filter(
                organization=self.org, action="scan.blocked"
            ).exists()
        )

    def test_network_schedule_with_one_bad_target_is_blocked(self):
        schedule = self._net("93.184.216.34, 10.0.0.5")
        with mock.patch("networkscanners.views.openvas_scanner") as launch:
            result = run_network_scheduled_scan.run(schedule.pk)
        self.assertEqual(result["status"], "blocked")
        launch.assert_not_called()


class WebhookSecretEncryptionTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    def test_secret_is_encrypted_at_rest_and_readable_via_orm(self):
        org = Organization.objects.get(pk=1)
        endpoint = WebhookEndpoint.objects.create(
            organization=org, url="https://hooks.example.test/x",
            secret="s3cret-signing-value",
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT secret FROM findings_webhookendpoint WHERE id = %s",
                [endpoint.pk],
            )
            raw = cursor.fetchone()[0]
        self.assertTrue(raw.startswith("fernet:"))
        self.assertNotIn("s3cret-signing-value", raw)
        endpoint.refresh_from_db()
        self.assertEqual(endpoint.secret, "s3cret-signing-value")
