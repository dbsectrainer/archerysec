"""Credential encryption at rest and key rotation tests."""

from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured
from django.db import connection
from django.test import TestCase, override_settings

from archerysettings.models import BurpSettingDb, OpenvasSettingDb, ZapSettingsDb
from common.encryption import _fernets, decrypt_value, encrypt_value, is_encrypted
from jiraticketing.models import jirasetting
from user_management.models import Organization


class CredentialEncryptionTest(TestCase):
    fixtures = [
        "fixtures/default_user_roles.json",
        "fixtures/default_organization.json",
    ]

    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.get(pk=1)

    def raw(self, table, column, pk):
        with connection.cursor() as cursor:
            cursor.execute(f"SELECT {column} FROM {table} WHERE id = %s", [pk])
            return cursor.fetchone()[0]

    def test_zap_api_key_is_encrypted_at_rest(self):
        setting = ZapSettingsDb.objects.create(
            zap_url="http://127.0.0.1",
            zap_port=8090,
            zap_api="super-secret-zap-key",
            enabled=True,
        )
        self.assertEqual(setting.zap_api, "super-secret-zap-key")
        raw = self.raw(setting._meta.db_table, "zap_api", setting.pk)
        self.assertTrue(raw.startswith("fernet:"))
        self.assertNotIn("super-secret-zap-key", raw)

    def test_burp_and_openvas_secrets_are_encrypted(self):
        burp = BurpSettingDb.objects.create(
            burp_url="http://127.0.0.1", burp_port="1337", burp_api_key="burp-secret"
        )
        openvas = OpenvasSettingDb.objects.create(
            host="127.0.0.1",
            port=9390,
            enabled=True,
            user="admin",
            password="openvas-secret",
        )
        self.assertTrue(
            self.raw(burp._meta.db_table, "burp_api_key", burp.pk).startswith("fernet:")
        )
        self.assertTrue(
            self.raw(openvas._meta.db_table, "password", openvas.pk).startswith(
                "fernet:"
            )
        )
        self.assertEqual(BurpSettingDb.objects.get(pk=burp.pk).burp_api_key, "burp-secret")
        self.assertEqual(
            OpenvasSettingDb.objects.get(pk=openvas.pk).password, "openvas-secret"
        )

    def test_jira_credentials_are_encrypted(self):
        jira = jirasetting.objects.create(
            jira_server="https://jira.example",
            jira_username="jira-user",
            jira_password="jira-token",
            organization=self.org,
        )
        self.assertEqual(jirasetting.objects.get(pk=jira.pk).jira_username, "jira-user")
        self.assertTrue(
            self.raw(jira._meta.db_table, "jira_password", jira.pk).startswith(
                "fernet:"
            )
        )

    def test_legacy_plaintext_values_remain_readable(self):
        self.assertEqual(decrypt_value("legacy-plaintext"), "legacy-plaintext")
        self.assertFalse(is_encrypted("legacy-plaintext"))

    def test_missing_key_is_an_explicit_error(self):
        _fernets.cache_clear()
        with override_settings(ARCHERYSEC_SECRETS_KEY="", ARCHERYSEC_SECRETS_KEYS=""):
            with self.assertRaises(ImproperlyConfigured):
                encrypt_value("needs-a-key")
        _fernets.cache_clear()

    def test_key_rotation_decrypts_old_tokens(self):
        old_key = Fernet.generate_key().decode()
        new_key = Fernet.generate_key().decode()
        with override_settings(
            ARCHERYSEC_SECRETS_KEY=old_key, ARCHERYSEC_SECRETS_KEYS=""
        ):
            _fernets.cache_clear()
            token = encrypt_value("rotate-me")
        with override_settings(
            ARCHERYSEC_SECRETS_KEY="",
            ARCHERYSEC_SECRETS_KEYS=f"{new_key},{old_key}",
        ):
            _fernets.cache_clear()
            self.assertEqual(decrypt_value(token), "rotate-me")
        _fernets.cache_clear()
