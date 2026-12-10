"""Administrative changes emit audit events scoped to the actor's organization."""

import uuid

from django.test import Client, TestCase

from archeryapi.keys import create_api_key
from findings.models import AuditEvent
from user_management.models import Organization, UserProfile

PASSWORD = "AuditTest!2345"


class AdminAuditTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)
        cls.admin = UserProfile.objects.create_user(
            name="Root", email="root@example.com", password=PASSWORD,
            role=1, organization=cls.org.id,
        )
        cls.admin.is_superuser = True
        cls.admin.save()

    def setUp(self):
        self.client = Client()
        assert self.client.login(username="root@example.com", password=PASSWORD)

    def _events(self, action):
        return AuditEvent.objects.filter(organization=self.org, action=action)

    def test_org_create_and_update_are_audited(self):
        self.client.post("/users/add_org/", {"name": "new-org", "description": "d"})
        self.assertEqual(self._events("org.created").count(), 1)
        created = Organization.objects.get(name="new-org")
        self.client.post(
            f"/users/edit_org/{created.uu_id}/",
            {"name": "renamed-org", "description": "d"},
        )
        self.assertEqual(self._events("org.updated").count(), 1)
        self.assertEqual(self._events("org.updated").first().actor, self.admin)

    def test_api_key_lifecycle_is_audited(self):
        self.client.post("/api/access-key/", {"name": "ci"})
        self.assertEqual(self._events("api_key.created").count(), 1)
        key, _ = create_api_key(user=self.admin, name="other")
        self.client.post(f"/api/access-key-rotate/{key.uu_id}/")
        self.assertEqual(self._events("api_key.rotated").count(), 1)
        self.client.post("/api/access-key-delete/", {"uu_id": str(key.uu_id)})
        self.assertEqual(self._events("api_key.deleted").count(), 1)

    def test_email_settings_save_and_delete_are_audited(self):
        self.client.post(
            "/settings/email_setting/",
            {"email_subject": "s", "email_message": "m", "to_email": "x@example.com"},
        )
        updated = self._events("settings.updated")
        self.assertEqual(updated.count(), 1)
        setting_id = updated.first().object_id
        self.client.post("/settings/del_setting/", {"setting_id": setting_id})
        self.assertEqual(self._events("settings.deleted").count(), 1)

    def test_api_key_events_record_only_the_key_name(self):
        self.client.post("/api/access-key/", {"name": "ci"})
        event = self._events("api_key.created").get()
        self.assertEqual(event.metadata, {"name": "ci"})
