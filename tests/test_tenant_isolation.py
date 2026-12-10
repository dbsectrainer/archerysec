"""Cross-organization isolation regression tests.

ArcherySec is multi-tenant: every row is owned by an ``Organization`` and every
request is executed on behalf of ``request.user.organization``. These tests
create two organizations and verify that a fully-privileged administrator of
organization B can neither read nor modify data that belongs to organization A.

The suite intentionally covers both the HTML endpoints and the v1 API because
they share view classes but are routed differently.
"""

import uuid

from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from notifications.signals import notify

from archerysettings.models import (BurpSettingDb, OpenvasSettingDb,
                                    ZapSettingsDb)
from archeryapi.models import OrgAPIKey
from cloudscanners.models import CloudScansDb, CloudScansResultsDb
from compliance.models import (DockleScanDb, DockleScanResultsDb, InspecScanDb,
                               InspecScanResultsDb)
from jiraticketing.models import jirasetting
from networkscanners.models import NetworkScanDb, NetworkScanResultsDb
from pentest.models import PentestScanDb, PentestScanResultsDb
from projects.models import ProjectDb
from staticscanners.models import StaticScansDb, StaticScanResultsDb
from tools.models import (NiktoResultDb, NiktoVulnDb, NmapResultDb,
                          SslscanResultDb)
from user_management.models import Organization, UserProfile, UserRoles
from webscanners.models import WebScanResultsDb, WebScansDb

User = get_user_model()

SECRET = "TENANT-A-SECRET-MARKER"
PASSWORD = "TenantTest!2345"


class TenantIsolationTest(TestCase):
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

        cls.user_a = UserProfile.objects.create_user(
            name="Admin A",
            email="admin-a@example.com",
            password=PASSWORD,
            role=1,
            organization=cls.org_a.id,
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
        cls.project_b = ProjectDb.objects.create(
            project_name="project-b", project_disc="", organization=cls.org_b
        )

        cls.web_scan_id = uuid.uuid4()
        cls.web_vuln_id = uuid.uuid4()
        WebScansDb.objects.create(
            scan_url="http://a.example",
            scan_id=cls.web_scan_id,
            scanner="Zap",
            project=cls.project_a,
            organization=cls.org_a,
        )
        WebScanResultsDb.objects.create(
            vuln_id=cls.web_vuln_id,
            scan_id=cls.web_scan_id,
            title=SECRET,
            severity="High",
            url="http://a.example",
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.net_scan_id = uuid.uuid4()
        cls.net_vuln_id = uuid.uuid4()
        NetworkScanDb.objects.create(
            scan_id=cls.net_scan_id,
            ip="10.0.0.1",
            scanner="Nmap",
            project=cls.project_a,
            organization=cls.org_a,
        )
        NetworkScanResultsDb.objects.create(
            vuln_id=cls.net_vuln_id,
            scan_id=cls.net_scan_id,
            title=SECRET,
            severity="High",
            ip="10.0.0.1",
            scanner="Nmap",
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.sast_scan_id = uuid.uuid4()
        cls.sast_vuln_id = uuid.uuid4()
        StaticScansDb.objects.create(
            scan_id=cls.sast_scan_id,
            scanner="Bandit",
            project=cls.project_a,
            organization=cls.org_a,
        )
        StaticScanResultsDb.objects.create(
            vuln_id=cls.sast_vuln_id,
            scan_id=cls.sast_scan_id,
            title=SECRET,
            severity="High",
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.cloud_scan_id = uuid.uuid4()
        cls.cloud_vuln_id = uuid.uuid4()
        CloudScansDb.objects.create(
            scan_id=cls.cloud_scan_id,
            scanner="ScoutSuite",
            project=cls.project_a,
            organization=cls.org_a,
        )
        CloudScansResultsDb.objects.create(
            vuln_id=cls.cloud_vuln_id,
            scan_id=cls.cloud_scan_id,
            title=SECRET,
            severity="High",
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.pentest_scan_id = uuid.uuid4()
        cls.pentest_vuln_id = uuid.uuid4()
        PentestScanDb.objects.create(
            scan_url="http://a.example",
            scan_id=cls.pentest_scan_id,
            project=cls.project_a,
            organization=cls.org_a,
        )
        PentestScanResultsDb.objects.create(
            vuln_id=cls.pentest_vuln_id,
            scan_id=cls.pentest_scan_id,
            vuln_name=SECRET,
            severity="High",
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.inspec_scan_id = uuid.uuid4()
        cls.inspec_vuln_id = uuid.uuid4()
        InspecScanDb.objects.create(
            scan_id=cls.inspec_scan_id,
            project=cls.project_a,
            organization=cls.org_a,
        )
        InspecScanResultsDb.objects.create(
            scan_id=cls.inspec_scan_id,
            vuln_id=cls.inspec_vuln_id,
            Name=SECRET,
            controls_tags_severity="High",
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.dockle_scan_id = uuid.uuid4()
        cls.dockle_vuln_id = uuid.uuid4()
        DockleScanDb.objects.create(
            scan_id=cls.dockle_scan_id,
            project=cls.project_a,
            organization=cls.org_a,
        )
        DockleScanResultsDb.objects.create(
            scan_id=cls.dockle_scan_id,
            vuln_id=cls.dockle_vuln_id,
            title=SECRET,
            level="FATAL",
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.nikto_scan_id = uuid.uuid4()
        cls.nikto_vuln_id = uuid.uuid4()
        NiktoResultDb.objects.create(
            scan_id=cls.nikto_scan_id,
            scan_url="http://a.example",
            project=cls.project_a,
            organization=cls.org_a,
        )
        NiktoVulnDb.objects.create(
            vuln_id=cls.nikto_vuln_id,
            scan_id=cls.nikto_scan_id,
            discription=SECRET,
            hostname="a.example",
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.sslscan_scan_id = uuid.uuid4()
        SslscanResultDb.objects.create(
            scan_id=cls.sslscan_scan_id,
            scan_url="http://a.example",
            sslscan_output=SECRET,
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.nmap_scan_id = uuid.uuid4()
        NmapResultDb.objects.create(
            scan_id=cls.nmap_scan_id,
            ip_address="10.0.0.1",
            project=cls.project_a,
            organization=cls.org_a,
        )

        cls.api_key = OrgAPIKey.objects.create(
            api_key="tenant-a-plaintext-key",
            name="tenant-a-key",
            organization=cls.org_a,
        )
        cls.jira_settings = jirasetting.objects.create(
            organization=cls.org_a,
            jira_server="https://tenant-a.atlassian.net",
            jira_username="tenant-a-jira-user",
            jira_password="TENANT-A-JIRA-SECRET",
        )
        # A notification belonging to tenant A must never appear for a B user.
        notify.send(cls.user_a, recipient=cls.user_a, verb=SECRET)

    def setUp(self):
        self.client_b = Client()
        assert self.client_b.login(
            username="admin-b@example.com", password=PASSWORD
        )

    # -- helpers ---------------------------------------------------------
    def assert_tenant_a_not_exposed(self, response):
        self.assertNotEqual(
            response.status_code,
            500,
            "endpoint raised an exception while serving a foreign tenant",
        )
        content = response.content.decode("utf-8", errors="ignore")
        self.assertNotIn(SECRET, content)

    # -- web -------------------------------------------------------------
    def test_web_vuln_list_is_organization_scoped(self):
        # Issue #676 regression.
        response = self.client_b.get(
            "/webscanners/list_vuln/", {"scan_id": str(self.web_scan_id)}
        )
        self.assertEqual(response.status_code, 404)

    def test_web_vuln_list_requires_scan_id(self):
        response = self.client_b.get("/webscanners/list_vuln/")
        self.assertEqual(response.status_code, 404)

    def test_web_vuln_info_is_organization_scoped(self):
        response = self.client_b.get(
            "/webscanners/list_vuln_info/",
            {"scan_id": str(self.web_scan_id), "scan_name": SECRET},
        )
        self.assert_tenant_a_not_exposed(response)

    def test_web_scan_details_is_organization_scoped(self):
        response = self.client_b.get(
            "/webscanners/scan_details/", {"vuln_id": str(self.web_vuln_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_web_api_is_organization_scoped(self):
        response = self.client_b.get(f"/api/v1/web-scans/{self.web_scan_id}/")
        self.assert_tenant_a_not_exposed(response)

    # -- network ---------------------------------------------------------
    def test_network_vuln_info_is_organization_scoped(self):
        response = self.client_b.get(
            "/networkscanners/list_vuln_info/",
            {"scan_id": str(self.net_scan_id), "ip": "10.0.0.1"},
        )
        self.assert_tenant_a_not_exposed(response)

    def test_network_scan_details_is_organization_scoped(self):
        response = self.client_b.get(
            "/networkscanners/scan_details/",
            {"vuln_id": str(self.net_vuln_id), "scanner": "Nmap"},
        )
        self.assert_tenant_a_not_exposed(response)

    # -- static ----------------------------------------------------------
    def test_static_vuln_list_is_organization_scoped(self):
        response = self.client_b.get(
            "/staticscanners/list_vuln/", {"scan_id": str(self.sast_scan_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_static_vuln_info_is_organization_scoped(self):
        response = self.client_b.get(
            "/staticscanners/list_vuln_info/",
            {"scan_id": str(self.sast_scan_id), "scan_name": SECRET},
        )
        self.assert_tenant_a_not_exposed(response)

    def test_static_scan_details_is_organization_scoped(self):
        response = self.client_b.get(
            "/staticscanners/scan_details/", {"vuln_id": str(self.sast_vuln_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_static_api_is_organization_scoped(self):
        response = self.client_b.get(f"/api/v1/sast-scans/{self.sast_scan_id}/")
        self.assert_tenant_a_not_exposed(response)

    # -- cloud -----------------------------------------------------------
    def test_cloud_vuln_list_is_organization_scoped(self):
        response = self.client_b.get(
            "/cloudscanners/list_vuln/", {"scan_id": str(self.cloud_scan_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_cloud_vuln_info_is_organization_scoped(self):
        response = self.client_b.get(
            "/cloudscanners/list_vuln_info/",
            {"scan_id": str(self.cloud_scan_id), "scan_name": SECRET},
        )
        self.assert_tenant_a_not_exposed(response)

    # -- pentest ---------------------------------------------------------
    def test_pentest_vuln_list_is_organization_scoped(self):
        response = self.client_b.get(
            "/pentest/vuln_list/",
            {
                "scan_id": str(self.pentest_scan_id),
                "project_id": str(self.project_a.uu_id),
            },
        )
        self.assert_tenant_a_not_exposed(response)

    def test_pentest_vuln_details_is_organization_scoped(self):
        response = self.client_b.get(
            "/pentest/vuln_details/", {"vuln_id": str(self.pentest_vuln_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_pentest_edit_vuln_is_organization_scoped(self):
        response = self.client_b.get(
            "/pentest/edit_vuln/", {"vuln_id": str(self.pentest_vuln_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    # -- compliance ------------------------------------------------------
    def test_inspec_vuln_list_is_organization_scoped(self):
        response = self.client_b.get(
            "/inspec/inspec_all_vuln/", {"scan_id": str(self.inspec_scan_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_inspec_vuln_data_is_organization_scoped(self):
        response = self.client_b.get(
            "/inspec/inspec_vuln_data/",
            {"scan_id": str(self.inspec_scan_id), "vuln_id": str(self.inspec_vuln_id)},
        )
        self.assert_tenant_a_not_exposed(response)

    def test_dockle_vuln_list_is_organization_scoped(self):
        response = self.client_b.get(
            "/dockle/dockle_all_vuln/", {"scan_id": str(self.dockle_scan_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_dockle_vuln_data_is_organization_scoped(self):
        response = self.client_b.get(
            "/dockle/dockle_vuln_data/",
            {"scan_id": str(self.dockle_scan_id), "vuln_id": str(self.dockle_vuln_id)},
        )
        self.assert_tenant_a_not_exposed(response)

    # -- tools -----------------------------------------------------------
    def test_sslscan_result_is_organization_scoped(self):
        response = self.client_b.get(
            "/tools/sslscan_result/", {"scan_id": str(self.sslscan_scan_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_nikto_result_is_organization_scoped(self):
        response = self.client_b.get(
            "/tools/nikto_result/", {"scan_id": str(self.nikto_scan_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_nikto_vuln_result_is_organization_scoped(self):
        response = self.client_b.get(
            "/tools/nikto_result_vul/", {"scan_id": str(self.nikto_scan_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    def test_nmap_result_is_organization_scoped(self):
        response = self.client_b.get(
            "/tools/nmap_result/", {"scan_id": str(self.nmap_scan_id)}
        )
        self.assert_tenant_a_not_exposed(response)

    # -- notifications ---------------------------------------------------
    def test_notifications_are_user_scoped(self):
        response = self.client_b.get("/webscanners/list_scans/")
        self.assert_tenant_a_not_exposed(response)

    # -- writes ----------------------------------------------------------
    def test_cannot_delete_foreign_web_vulnerability(self):
        self.client_b.post(
            "/webscanners/vuln_delete/",
            {"vuln_id": str(self.web_vuln_id), "scan_id": str(self.web_scan_id)},
        )
        self.assertTrue(
            WebScanResultsDb.objects.filter(vuln_id=self.web_vuln_id).exists()
        )

    def test_cannot_delete_foreign_static_scan(self):
        self.client_b.post(
            "/staticscanners/scan_delete/", {"scan_id": str(self.sast_scan_id)}
        )
        self.assertTrue(StaticScansDb.objects.filter(scan_id=self.sast_scan_id).exists())

    def test_cannot_mark_foreign_network_vulnerability(self):
        self.client_b.post(
            "/networkscanners/vuln_mark/",
            {
                "vuln_id": str(self.net_vuln_id),
                "scan_id": str(self.net_scan_id),
                "scanner": "Nmap",
                "ip": "10.0.0.1",
                "status": "Closed",
                "false": "Yes",
                "note": "foreign write",
            },
        )
        finding = NetworkScanResultsDb.objects.get(vuln_id=self.net_vuln_id)
        self.assertNotEqual(finding.vuln_status, "Closed")

    def test_cannot_edit_foreign_pentest_vulnerability(self):
        self.client_b.post(
            "/pentest/edit_vuln/",
            {
                "vuln_id": str(self.pentest_vuln_id),
                "scan_id": str(self.pentest_scan_id),
                "project_id": str(self.project_a.uu_id),
                "vuln_name": "hijacked",
                "vuln_severity": "Low",
                "vuln_instance": "http://a.example",
                "vuln_description": "hijacked",
                "vuln_solution": "hijacked",
                "vuln_reference": "hijacked",
            },
        )
        finding = PentestScanResultsDb.objects.get(vuln_id=self.pentest_vuln_id)
        self.assertEqual(finding.vuln_name, SECRET)

    def test_cannot_delete_foreign_inspec_scan(self):
        self.client_b.post(
            "/inspec/del_inspec/", {"scan_id": str(self.inspec_scan_id)}
        )
        self.assertTrue(InspecScanDb.objects.filter(scan_id=self.inspec_scan_id).exists())

    def test_cannot_delete_foreign_dockle_scan(self):
        self.client_b.post(
            "/dockle/del_dockle/", {"scan_id": str(self.dockle_scan_id)}
        )
        self.assertTrue(DockleScanDb.objects.filter(scan_id=self.dockle_scan_id).exists())

    def test_cannot_delete_foreign_nikto_vulnerability(self):
        self.client_b.post(
            "/tools/nikto_vuln_del/",
            {"del_vuln": str(self.nikto_vuln_id), "scan_id": str(self.nikto_scan_id)},
        )
        self.assertTrue(NiktoVulnDb.objects.filter(vuln_id=self.nikto_vuln_id).exists())

    def test_cannot_delete_foreign_sslscan(self):
        self.client_b.post(
            "/tools/sslcan_del/", {"scan_id": str(self.sslscan_scan_id)}
        )
        self.assertTrue(
            SslscanResultDb.objects.filter(scan_id=self.sslscan_scan_id).exists()
        )

    def test_dashboard_only_lists_own_projects(self):
        response = self.client_b.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8", errors="ignore")
        self.assertIn("project-b", content)
        self.assertNotIn("project-a", content)

    def test_dashboard_export_rejects_foreign_project(self):
        response = self.client_b.post(
            "/dashboard/export/",
            {
                "project_id": str(self.project_a.uu_id),
                "type": "json",
                "severity": "All",
            },
        )
        self.assertEqual(response.status_code, 404)

    def test_compliance_exports_are_tenant_scoped(self):
        for url in ("/inspec/export/", "/dockle/export/"):
            response = self.client_b.post(
                url, {"scan_id": str(self.inspec_scan_id), "type": "json"}
            )
            self.assertNotEqual(response.status_code, 500)
            content = response.content.decode("utf-8", errors="ignore")
            self.assertNotIn(SECRET, content)

    def test_jira_setting_write_does_not_change_another_tenant(self):
        before = jirasetting.objects.get(pk=self.jira_settings.pk)
        self.client_b.post(
            "/jira/jira_setting/",
            {
                "jira_url": "https://tenant-b.atlassian.net",
                "jira_username": "tenant-b",
                "jira_password": "tenant-b-token",
            },
        )
        after = jirasetting.objects.get(pk=self.jira_settings.pk)
        self.assertEqual(after.jira_server, before.jira_server)
        self.assertEqual(after.jira_username, before.jira_username)
        self.assertEqual(after.jira_password, before.jira_password)

    def test_settings_endpoints_do_not_expose_another_tenant(self):
        for url in (
            "/api/v1/zap-settings/",
            "/api/v1/burp-settings/",
            "/api/v1/openvas-settings/",
        ):
            response = self.client_b.get(url)
            self.assertNotEqual(response.status_code, 500)
            content = response.content.decode("utf-8", errors="ignore")
            self.assertNotIn("TENANT-A-ZAP-SECRET", content)
            self.assertNotIn("TENANT-A-BURP-SECRET", content)
            self.assertNotIn("TENANT-A-OPENVAS-SECRET", content)

    def test_user_list_is_tenant_scoped(self):
        response = self.client_b.get("/api/v1/users/user/")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8", errors="ignore")
        self.assertNotIn("admin-a@example.com", content)

    def test_project_list_is_tenant_scoped(self):
        response = self.client_b.get("/api/v1/project-list/")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8", errors="ignore")
        self.assertNotIn("project-a", content)

    def test_all_scans_api_is_tenant_scoped(self):
        response = self.client_b.get("/api/v1/all-scans/")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8", errors="ignore")
        self.assertNotIn(SECRET, content)

    def test_scan_list_pages_are_tenant_scoped(self):
        for url in (
            "/webscanners/list_scans/",
            "/staticscanners/list_scans/",
            "/cloudscanners/list_scans/",
            "/networkscanners/list_scans/",
        ):
            response = self.client_b.get(url)
            self.assertNotEqual(response.status_code, 500)
            content = response.content.decode("utf-8", errors="ignore")
            self.assertNotIn(SECRET, content)
            self.assertNotIn("http://a.example", content)

    def test_cannot_delete_foreign_web_scan(self):
        self.client_b.post(
            "/webscanners/scan_delete/", {"scan_id": str(self.web_scan_id)}
        )
        self.assertTrue(WebScansDb.objects.filter(scan_id=self.web_scan_id).exists())

    def test_cannot_delete_foreign_network_scan(self):
        self.client_b.post(
            "/networkscanners/scan_delete/", {"scan_id": str(self.net_scan_id)}
        )
        self.assertTrue(
            NetworkScanDb.objects.filter(scan_id=self.net_scan_id).exists()
        )

    def test_cannot_delete_foreign_cloud_scan(self):
        self.client_b.post(
            "/cloudscanners/scan_delete/", {"scan_id": str(self.cloud_scan_id)}
        )
        self.assertTrue(
            CloudScansDb.objects.filter(scan_id=self.cloud_scan_id).exists()
        )

    # -- own data remains visible ---------------------------------------
    def test_cannot_mark_foreign_web_or_static_or_cloud_vulnerability(self):
        cases = [
            ("/webscanners/vuln_mark/", self.web_vuln_id, self.web_scan_id),
            ("/staticscanners/vuln_mark/", self.sast_vuln_id, self.sast_scan_id),
            ("/cloudscanners/vuln_mark/", self.cloud_vuln_id, self.cloud_scan_id),
        ]
        for url, vuln_id, scan_id in cases:
            self.client_b.post(
                url,
                {
                    "vuln_id": str(vuln_id),
                    "scan_id": str(scan_id),
                    "false": "Yes",
                    "status": "Closed",
                    "vuln_name": SECRET,
                    "note": "foreign",
                },
            )
            if url.startswith("/webscanners"):
                row = WebScanResultsDb.objects.get(vuln_id=vuln_id)
            elif url.startswith("/staticscanners"):
                row = StaticScanResultsDb.objects.get(vuln_id=vuln_id)
            else:
                row = CloudScansResultsDb.objects.get(vuln_id=vuln_id)
            self.assertNotEqual(row.vuln_status, "Closed")

    def test_cannot_delete_foreign_vulnerability_rows(self):
        self.client_b.post(
            "/staticscanners/vuln_delete/",
            {"vuln_id": str(self.sast_vuln_id), "scan_id": str(self.sast_scan_id)},
        )
        self.client_b.post(
            "/cloudscanners/vuln_delete/",
            {"vuln_id": str(self.cloud_vuln_id), "scan_id": str(self.cloud_scan_id)},
        )
        self.client_b.post(
            "/inspec/inspec_del_vuln/",
            {"del_vuln": str(self.inspec_vuln_id), "scan_id": str(self.inspec_scan_id)},
        )
        self.client_b.post(
            "/dockle/dockle_del_vuln/",
            {"del_vuln": str(self.dockle_vuln_id), "scan_id": str(self.dockle_scan_id)},
        )
        self.client_b.post(
            "/pentest/del_vuln/",
            {
                "vuln_id": str(self.pentest_vuln_id),
                "scan_id": str(self.pentest_scan_id),
                "project_id": str(self.project_a.uu_id),
            },
        )
        self.assertTrue(
            StaticScanResultsDb.objects.filter(vuln_id=self.sast_vuln_id).exists()
        )
        self.assertTrue(
            CloudScansResultsDb.objects.filter(vuln_id=self.cloud_vuln_id).exists()
        )
        self.assertTrue(
            InspecScanResultsDb.objects.filter(vuln_id=self.inspec_vuln_id).exists()
        )
        self.assertTrue(
            DockleScanResultsDb.objects.filter(vuln_id=self.dockle_vuln_id).exists()
        )
        self.assertTrue(
            PentestScanResultsDb.objects.filter(vuln_id=self.pentest_vuln_id).exists()
        )

    def test_cannot_delete_foreign_tool_scans(self):
        self.client_b.post("/tools/nikto_scan_del/", {"scan_id": str(self.nikto_scan_id)})
        self.client_b.post("/tools/nmap_scan_del/", {"ip_address": "10.0.0.1"})
        self.assertTrue(NiktoResultDb.objects.filter(scan_id=self.nikto_scan_id).exists())
        self.assertTrue(NmapResultDb.objects.filter(scan_id=self.nmap_scan_id).exists())

    def test_api_v1_network_detail_is_scoped(self):
        response = self.client_b.get(f"/api/v1/network-scans/{self.net_scan_id}/")
        self.assert_tenant_a_not_exposed(response)

    def test_cannot_delete_foreign_api_key(self):
        self.client_b.post(
            "/api/access-key-delete/", {"uu_id": str(self.api_key.uu_id)}
        )
        self.assertTrue(OrgAPIKey.objects.filter(pk=self.api_key.pk).exists())

    def test_cannot_upload_a_report_to_a_foreign_project(self):
        from django.core.files.uploadedfile import SimpleUploadedFile

        upload = SimpleUploadedFile(
            "report.json", b'{"results": []}', content_type="application/json"
        )
        response = self.client_b.post(
            "/report-upload/upload/",
            {
                "project_id": str(self.project_a.uu_id),
                "scanner": "banditscan",
                "target": "http://b.example",
                "file": upload,
            },
        )
        self.assertNotEqual(response.status_code, 500)
        self.assertFalse(StaticScansDb.objects.filter(organization=self.org_b).exists())

    def test_cannot_edit_or_delete_foreign_user(self):
        target = UserProfile.objects.get(email="admin-a@example.com")
        self.client_b.post(
            f"/users/edit_user/{target.uu_id}/",
            {
                "email": target.email,
                "password": "Hijacked!2345",
                "name": "HIJACKED",
                "image": "",
                "role": target.role_id,
            },
        )
        target.refresh_from_db()
        self.assertEqual(target.name, "Admin A")
        self.client_b.post("/users/list_user/", {"user_id": str(target.uu_id)})
        self.assertTrue(UserProfile.objects.filter(pk=target.pk).exists())

    def test_cannot_edit_foreign_project(self):
        response = self.client_b.post(
            "/projects/project_edit/",
            {
                "project_id": str(self.project_a.uu_id),
                "projectname": "HIJACKED",
                "projectstart": "",
                "projectend": "",
                "projectowner": "",
                "project_disc": "",
            },
        )
        self.assertNotEqual(response.status_code, 500)
        self.project_a.refresh_from_db()
        self.assertEqual(self.project_a.project_name, "project-a")

    def test_own_web_vulnerability_is_visible(self):
        client_a = Client()
        assert client_a.login(username="admin-a@example.com", password=PASSWORD)
        response = client_a.get(
            "/webscanners/list_vuln/", {"scan_id": str(self.web_scan_id)}
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(SECRET, response.content.decode("utf-8", errors="ignore"))
