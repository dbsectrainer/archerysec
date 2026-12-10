"""Authentication abuse-resistance tests."""

from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient

from user_management.models import Organization, UserProfile


class AuthHardeningTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)
        cls.user = UserProfile.objects.create_user(
            name="Auth", email="auth-known@example.com", password="Auth!2345",
            role=1, organization=cls.org.id,
        )

    def test_forgot_password_does_not_enumerate_accounts(self):
        client = APIClient()
        known = client.post(
            "/api/v1/auth/forgot-pass/", {"email": "auth-known@example.com"}, format="json"
        )
        unknown = client.post(
            "/api/v1/auth/forgot-pass/", {"email": "nobody@example.com"}, format="json"
        )
        self.assertEqual(known.status_code, 200)
        self.assertEqual(unknown.status_code, 200)
        self.assertEqual(known.data, unknown.data)

    def test_reset_user_password_unknown_email_is_generic(self):
        response = APIClient().post(
            "/api/v1/forget-user-password/",
            {"email": "nobody@example.com"},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("activation_link", response.data)

    def test_invite_email_failure_does_not_leak_activation_link(self):
        client = APIClient()
        client.force_authenticate(user=self.user)
        with patch(
            "user_management.views.send_invitation_email",
            side_effect=Exception("smtp unavailable"),
        ):
            response = client.post(
                "/api/v1/invite-user/",
                {
                    "email": "invitee@example.com",
                    "name": "Invitee",
                    "role": 3,
                },
                format="json",
            )
        self.assertEqual(response.status_code, 201)
        self.assertNotIn("activation_link", response.data)
