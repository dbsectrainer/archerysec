"""Security-defaults regression tests for the 2.0.7 / 2.1 hardening work."""

import os
import subprocess
import sys
from pathlib import Path

from django.conf import settings
from django.test import Client, SimpleTestCase, TestCase

from archeryapi.models import OrgAPIKey
from projects.models import ProjectDb
from user_management.models import Organization, UserProfile

BASE_DIR = Path(settings.BASE_DIR).resolve()
PASSWORD = "SecurityTest!2345"


class SettingsDefaultsTest(SimpleTestCase):
    def test_debug_toolbar_not_in_base_settings(self):
        self.assertNotIn("debug_toolbar", settings.INSTALLED_APPS)
        self.assertNotIn(
            "debug_toolbar.middleware.DebugToolbarMiddleware", settings.MIDDLEWARE
        )

    def test_no_wildcard_allowed_hosts(self):
        self.assertNotIn("*", settings.ALLOWED_HOSTS)

    def test_cors_is_not_allow_all(self):
        self.assertFalse(settings.CORS_ALLOW_ALL_ORIGINS)

    def test_csrf_trusted_origins_is_a_list(self):
        self.assertIsInstance(settings.CSRF_TRUSTED_ORIGINS, list)

    def test_cookie_hardening_present_outside_debug(self):
        self.assertFalse(settings.DEBUG)
        self.assertTrue(settings.SESSION_COOKIE_HTTPONLY)
        self.assertEqual(settings.SESSION_COOKIE_SAMESITE, "Lax")
        self.assertEqual(settings.CSRF_COOKIE_SAMESITE, "Lax")


class SettingsRefuseUnsafeStartupTest(SimpleTestCase):
    def _run_without(self, **env_overrides):
        env = os.environ.copy()
        env.pop("DJANGO_SECRET_KEY", None)
        env.pop("DJANGO_ALLOWED_HOSTS", None)
        env.pop("DJANGO_DEBUG", None)
        env.update(env_overrides)
        return subprocess.run(
            [
                sys.executable,
                "-c",
                "from archerysecurity.settings import base",
            ],
            cwd=BASE_DIR,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_refuses_to_start_without_secret_key(self):
        result = self._run_without()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DJANGO_SECRET_KEY", result.stderr)

    def test_refuses_to_start_without_allowed_hosts(self):
        result = self._run_without(DJANGO_SECRET_KEY="a-real-secret")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DJANGO_ALLOWED_HOSTS", result.stderr)


class ApiKeyIsolationTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org_a = Organization.objects.get(pk=1)
        cls.org_b = Organization.objects.create(
            name="org-b", description="", logo="", contact="", address=""
        )
        cls.user_a = UserProfile.objects.create_user(
            name="A", email="a@example.com", password=PASSWORD, role=1,
            organization=cls.org_a.id,
        )
        cls.user_b = UserProfile.objects.create_user(
            name="B", email="b@example.com", password=PASSWORD, role=1,
            organization=cls.org_b.id,
        )
        cls.key_a = OrgAPIKey.objects.create(
            api_key="key-for-org-a",
            name="test",
            created_by=cls.user_a,
            organization=cls.org_a,
        )
        cls.project_a = ProjectDb.objects.create(
            project_name="a-secret-project", project_disc="", organization=cls.org_a
        )

    def test_session_user_cannot_use_foreign_key(self):
        client = Client()
        client.login(username="b@example.com", password=PASSWORD)
        # project-create requires the API key permission (it is not ORed with
        # IsAuthenticated), so a logged-in user presenting another tenant's
        # key is rejected before any object is created.
        response = client.post(
            "/api/v1/project-create/",
            data={"project_name": "attempted-cross-tenant", "project_disc": "x"},
            content_type="application/json",
            HTTP_X_API_KEY=self.key_a.api_key,
        )
        self.assertEqual(response.status_code, 403)

    def test_api_key_authenticates_key_owner(self):
        client = Client()
        response = client.get(
            "/api/v1/project-list/", HTTP_X_API_KEY=self.key_a.api_key
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        # The key owner's project is visible; no tenant B data exists.
        self.assertIn("a-secret-project", str(payload))

    def test_inactive_key_is_rejected(self):
        self.key_a.is_active = False
        self.key_a.save(update_fields=["is_active"])
        client = Client()
        response = client.get(
            "/api/v1/project-list/", HTTP_X_API_KEY=self.key_a.api_key
        )
        self.assertEqual(response.status_code, 403)
