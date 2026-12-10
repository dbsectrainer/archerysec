"""v1 API-key scopes, plaintext fallback removal, lockout, upload limits."""

from datetime import timedelta

from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from archeryapi.keys import create_api_key, rotate_api_key
from archeryapi.models import OrgAPIKey
from common.uploads import UploadTooLarge, enforce_upload_size
from user_management.models import Organization, UserProfile

PASSWORD = "TenantTest!2345"


class ApiKeyHardeningTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)
        cls.admin = UserProfile.objects.create_user(
            name="Admin", email="admin@example.com", password=PASSWORD,
            role=1, organization=cls.org.id,
        )

    def setUp(self):
        cache.clear()
        self.client = Client()

    def _get(self, raw, path="/api/v1/project-list/"):
        return self.client.get(path, HTTP_X_API_KEY=raw)

    def _post(self, raw, path="/api/v1/project-create/", data=None):
        return self.client.post(
            path, data or {"project_name": "p", "project_disc": "d"},
            HTTP_X_API_KEY=raw,
        )

    def test_plaintext_key_is_not_accepted(self):
        OrgAPIKey.objects.create(
            api_key="legacy-plaintext", key_hash="", name="legacy",
            created_by=self.admin, organization=self.org,
        )
        self.assertEqual(self._get("legacy-plaintext").status_code, 403)

    def test_unscoped_key_keeps_full_v1_access(self):
        _, raw = create_api_key(user=self.admin, name="legacy-full")
        self.assertEqual(self._get(raw).status_code, 200)

    def test_read_scope_allows_get_but_not_post(self):
        _, raw = create_api_key(user=self.admin, name="ro", scopes=["v1:read"])
        self.assertEqual(self._get(raw).status_code, 200)
        self.assertEqual(self._post(raw).status_code, 403)

    def test_v2_only_scope_cannot_use_v1(self):
        _, raw = create_api_key(user=self.admin, name="v2", scopes=["v2:read"])
        self.assertEqual(self._get(raw).status_code, 403)

    def test_write_scope_allows_post(self):
        _, raw = create_api_key(user=self.admin, name="rw", scopes=["v1:write"])
        self.assertNotEqual(self._post(raw).status_code, 403)

    @override_settings(API_KEY_FAILURE_LIMIT=3)
    def test_repeated_bad_keys_lock_out_the_client(self):
        _, good = create_api_key(user=self.admin, name="good")
        for _ in range(3):
            self.assertEqual(self._get("wrong-key").status_code, 403)
        # Even a valid key is refused once the failure limit is reached.
        self.assertEqual(self._get(good).status_code, 403)
        cache.clear()
        self.assertEqual(self._get(good).status_code, 200)

    def test_rotation_can_reset_expiry(self):
        key, _ = create_api_key(
            user=self.admin, name="exp",
            expires_at=timezone.now() - timedelta(days=1),
        )
        new_expiry = timezone.now() + timedelta(days=30)
        raw = rotate_api_key(key, expires_at=new_expiry)
        key.refresh_from_db()
        self.assertEqual(key.expires_at, new_expiry)
        self.assertEqual(self._get(raw).status_code, 200)

    @override_settings(ARCHERYSEC_MAX_UPLOAD_SIZE=10)
    def test_enforce_upload_size(self):
        enforce_upload_size(10)
        with self.assertRaises(UploadTooLarge):
            enforce_upload_size(11)

    @override_settings(ARCHERYSEC_MAX_UPLOAD_SIZE=10)
    def test_api_upload_over_limit_is_rejected(self):
        _, raw = create_api_key(user=self.admin, name="up")
        response = self.client.post(
            "/api/v1/uploadscan/",
            {
                "project_id": "00000000-0000-0000-0000-000000000000",
                "scanner": "bandit_scan",
                "filename": SimpleUploadedFile("r.json", b"x" * 50),
            },
            HTTP_X_API_KEY=raw,
        )
        self.assertEqual(response.status_code, 413)

    def test_api_upload_unknown_project_is_404_not_500(self):
        _, raw = create_api_key(user=self.admin, name="up2")
        response = self.client.post(
            "/api/v1/uploadscan/",
            {
                "project_id": "00000000-0000-0000-0000-000000000000",
                "scanner": "bandit_scan",
                "filename": SimpleUploadedFile("r.json", b"{}"),
            },
            HTTP_X_API_KEY=raw,
        )
        self.assertEqual(response.status_code, 404)
