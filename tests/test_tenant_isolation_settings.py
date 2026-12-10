"""Two-organization regression tests for the roadmap-review tenant findings.

Covers: Burp/Arachni result export, organization management, scanner settings
save/load, and the email notification recipient lookup.
"""

import uuid
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import Client, TestCase

from archerysettings.load_settings import ArcherySettings
from archerysettings.models import (ArachniSettingsDb, BurpSettingDb, EmailDb,
                                    NmapVulnersSettingDb, OpenvasSettingDb,
                                    ZapSettingsDb)
from archerysettings.save_settings import SaveSettings
from projects.models import ProjectDb
from user_management.models import Organization, UserProfile
from utility.email_notify import email_sch_notify
from webscanners.models import WebScanResultsDb

User = get_user_model()
SECRET = "TENANT-A-EXPORT-SECRET"
PASSWORD = "TenantTest!2345"


class TenantIsolationSettingsTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org_a = Organization.objects.get(pk=1)
        cls.org_b = Organization.objects.create(
            name="organization-b",
            description="Second tenant",
            logo="",
            contact="",
            address="",
        )
        cls.user_b = UserProfile.objects.create_user(
            name="Admin B",
            email="admin-b@example.com",
            password=PASSWORD,
            role=1,
            organization=cls.org_b.id,
        )
        cls.project_a = ProjectDb.objects.create(
            project_name="project-a", project_disc="", organization=cls.org_a
        )
        cls.scan_ids = {}
        for scanner in ("Burp", "Arachni"):
            scan_id = uuid.uuid4()
            cls.scan_ids[scanner] = scan_id
            WebScanResultsDb.objects.create(
                vuln_id=uuid.uuid4(),
                scan_id=scan_id,
                title=SECRET,
                severity="High",
                url="http://a.example",
                scanner=scanner,
                project=cls.project_a,
                organization=cls.org_a,
            )

    def setUp(self):
        self.client_b = Client()
        self.assertTrue(
            self.client_b.login(username="admin-b@example.com", password=PASSWORD)
        )

    # -- result export ---------------------------------------------------
    def _export(self, path, scanner):
        return self.client_b.post(
            path, {"scan_id": str(self.scan_ids[scanner]), "type": "csv"}
        )

    def test_burp_export_hides_foreign_results(self):
        response = self._export("/burpscanner/export/", "Burp")
        self.assertNotIn(SECRET, response.content.decode(errors="ignore"))

    def test_arachni_export_hides_foreign_results(self):
        response = self._export("/arachniscanner/export/", "Arachni")
        self.assertNotIn(SECRET, response.content.decode(errors="ignore"))

    # -- organization management ----------------------------------------
    def test_tenant_admin_cannot_manage_organizations(self):
        self.assertEqual(self.client_b.get("/users/list_org/").status_code, 403)
        response = self.client_b.post(
            "/users/add_org/", {"name": "evil", "description": "x"}
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Organization.objects.filter(name="evil").exists())
        response = self.client_b.post(
            f"/users/edit_org/{self.org_a.uu_id}/",
            {"name": "renamed", "description": "x"},
        )
        self.assertEqual(response.status_code, 403)
        self.org_a.refresh_from_db()
        self.assertNotEqual(self.org_a.name, "renamed")

    # -- settings save/load ---------------------------------------------
    def test_save_settings_does_not_delete_foreign_rows(self):
        ZapSettingsDb.objects.create(
            zap_url="a-zap", zap_api="k", zap_port=1, enabled=True,
            organization=self.org_a
        )
        BurpSettingDb.objects.create(
            burp_url="a-burp", burp_port=1, burp_api_key="k", organization=self.org_a
        )
        ArachniSettingsDb.objects.create(
            arachni_url="a-arachni", arachni_port=1, organization=self.org_a
        )
        NmapVulnersSettingDb.objects.create(
            enabled=True, version=True, online=True, timing=1, organization=self.org_a
        )
        saver = SaveSettings("/nonexistent.json", self.org_b)
        saver.save_zap_settings("k", "b-zap", 2, uuid.uuid4())
        saver.save_burp_settings("b-burp", 2, "k", uuid.uuid4())
        saver.save_arachni_settings("b-arachni", 2, "u", "p")
        saver.nmap_vulners(True, True, True, 2)

        self.assertTrue(ZapSettingsDb.objects.filter(organization=self.org_a).exists())
        self.assertTrue(BurpSettingDb.objects.filter(organization=self.org_a).exists())
        self.assertTrue(
            ArachniSettingsDb.objects.filter(organization=self.org_a).exists()
        )
        self.assertTrue(
            NmapVulnersSettingDb.objects.filter(organization=self.org_a).exists()
        )
        self.assertTrue(ZapSettingsDb.objects.filter(organization=self.org_b).exists())

    def test_openvas_settings_saved_under_callers_organization(self):
        SaveSettings("/nonexistent.json", self.org_b).openvas_settings(
            "host", 9390, True, "user", "pw", uuid.uuid4()
        )
        row = OpenvasSettingDb.objects.get(host="host")
        self.assertEqual(row.organization_id, self.org_b.id)

    def test_load_settings_ignores_foreign_credentials(self):
        ZapSettingsDb.objects.create(
            zap_url="a-zap", zap_api="a-key", zap_port=1, enabled=True,
            organization=self.org_a
        )
        OpenvasSettingDb.objects.create(
            host="a-host", enabled=True, user="a", password="a-pw",
            organization=self.org_a,
        )
        loader = ArcherySettings("/nonexistent.json", self.org_b)
        self.assertIsNone(loader.zap_api_key("b"))
        self.assertIsNone(loader.zap_host())
        self.assertIsNone(loader.openvas_host())
        self.assertIsNone(loader.openvas_pass())

    def test_settings_helpers_require_an_organization(self):
        with self.assertRaises(ValueError):
            SaveSettings("/nonexistent.json", None)
        with self.assertRaises(ValueError):
            ArcherySettings("/nonexistent.json", None)

    # -- email -----------------------------------------------------------
    def test_email_notify_uses_only_callers_organization(self):
        EmailDb.objects.create(
            subject="s", message="m", recipient_list="a-recipient@example.com",
            organization=self.org_a,
        )
        with mock.patch("utility.email_notify.send_mail") as send:
            email_sch_notify("s", "m", organization=self.org_b)
        recipients = send.call_args[0][3]
        self.assertNotIn("a-recipient@example.com", recipients)
