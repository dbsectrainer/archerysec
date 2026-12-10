"""Invite / password-reset tokens are stored hashed, single-use, and safe."""

from datetime import datetime, timedelta

from django.test import Client, TestCase
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from common.tokens import hash_token, token_matches
from user_management.models import UserProfile

PASSWORD = "OldPassw0rd!2345"
NEW_PASSWORD = "NewPassw0rd!2345"


class TokenHelperTest(TestCase):
    def test_hash_is_not_the_raw_token_and_matches_only_itself(self):
        digest = hash_token("abc")
        self.assertNotEqual(digest, "abc")
        self.assertTrue(token_matches(digest, "abc"))
        self.assertFalse(token_matches(digest, "abd"))
        self.assertFalse(token_matches(None, "abc"))
        self.assertFalse(token_matches(digest, ""))


class ResetFlowTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    def setUp(self):
        self.user = UserProfile.objects.create_user(
            name="Reset User", email="reset@example.com", password=PASSWORD,
            role=2, organization=1,
        )
        self.client = Client()

    def _url(self, name, token, user=None):
        user = user or self.user
        uid = urlsafe_base64_encode(force_bytes(user.uu_id))
        return reverse(f"archeryapi:{name}", kwargs={"uid": uid, "token": token})

    def _arm(self, raw="raw-token", hours=1):
        self.user.pass_token = hash_token(raw)
        self.user.token_time = datetime.now() + timedelta(hours=hours)
        self.user.save()

    def _reset(self, token="raw-token"):
        return self.client.post(
            self._url("reset-password", token),
            {"password": NEW_PASSWORD}, content_type="application/json",
        )

    def test_valid_token_resets_password_and_is_single_use(self):
        self._arm()
        self.assertEqual(self._reset().status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(NEW_PASSWORD))
        self.assertIsNone(self.user.pass_token)
        self.assertEqual(self._reset().status_code, 400)

    def test_stored_hash_is_not_usable_as_a_token(self):
        self._arm()
        self.assertEqual(self._reset(token=hash_token("raw-token")).status_code, 400)

    def test_expired_token_is_rejected(self):
        self._arm(hours=-1)
        self.assertEqual(self._reset().status_code, 400)

    def test_missing_expiry_is_rejected_not_500(self):
        self._arm()
        self.user.token_time = None
        self.user.save()
        self.assertEqual(self._reset().status_code, 400)

    def test_reset_does_not_reactivate_a_disabled_account(self):
        self._arm()
        self.user.is_active = False
        self.user.save()
        self._reset()
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)

    def test_malformed_uid_is_400_not_500(self):
        response = self.client.post(
            reverse("archeryapi:reset-password", kwargs={"uid": "!!", "token": "t"}),
            {"password": NEW_PASSWORD}, content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)

    def test_activation_activates_and_clears_token(self):
        self.user.is_active = False
        self._arm("invite-token", hours=24)
        response = self.client.post(
            self._url("activate-user", "invite-token"),
            {"password": NEW_PASSWORD}, content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_active)
        self.assertIsNone(self.user.pass_token)

    def test_reset_request_stores_only_a_hash(self):
        response = self.client.post(
            reverse("archeryapi:forget-user-password"),
            {"email": "reset@example.com"}, content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual(len(self.user.pass_token), 64)
