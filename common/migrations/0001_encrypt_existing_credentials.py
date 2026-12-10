"""Encrypt credentials that were stored in plaintext or signed (not encrypted)."""

from django.core import signing
from django.db import migrations

from common.encryption import decrypt_value, encrypt_value, is_encrypted


def _decode_signed(value):
    if not value or is_encrypted(value):
        return value
    try:
        return signing.loads(value)
    except Exception:
        return value


def _encrypt_rows(apps, model_name, fields, decode=False):
    model = apps.get_model(*model_name.split("."))
    for row in model.objects.all().iterator():
        updates = {}
        for field in fields:
            value = getattr(row, field)
            if value and not is_encrypted(value):
                plain = _decode_signed(value) if decode else value
                updates[field] = encrypt_value(plain)
        if updates:
            model.objects.filter(pk=row.pk).update(**updates)


def encrypt_credentials(apps, schema_editor):
    _encrypt_rows(
        apps,
        "archerysettings.ZapSettingsDb",
        ["zap_api"],
    )
    _encrypt_rows(
        apps,
        "archerysettings.ArachniSettingsDb",
        ["arachni_pass"],
    )
    _encrypt_rows(
        apps,
        "archerysettings.BurpSettingDb",
        ["burp_api_key"],
    )
    _encrypt_rows(
        apps,
        "archerysettings.OpenvasSettingDb",
        ["password"],
    )
    _encrypt_rows(
        apps,
        "webscanners.cookie_db",
        ["cookie"],
    )
    _encrypt_rows(
        apps,
        "jiraticketing.jirasetting",
        ["jira_username", "jira_password"],
        decode=True,
    )
    _encrypt_rows(
        apps,
        "findings.ScannerConfig",
        ["credentials"],
    )


def decrypt_credentials(apps, schema_editor):
    mapping = [
        ("archerysettings.ZapSettingsDb", ["zap_api"]),
        ("archerysettings.ArachniSettingsDb", ["arachni_pass"]),
        ("archerysettings.BurpSettingDb", ["burp_api_key"]),
        ("archerysettings.OpenvasSettingDb", ["password"]),
        ("webscanners.cookie_db", ["cookie"]),
        ("jiraticketing.jirasetting", ["jira_username", "jira_password"]),
        ("findings.ScannerConfig", ["credentials"]),
    ]
    for model_name, fields in mapping:
        model = apps.get_model(*model_name.split("."))
        for row in model.objects.all().iterator():
            updates = {}
            for field in fields:
                value = getattr(row, field)
                if is_encrypted(value):
                    updates[field] = decrypt_value(value)
            if updates:
                model.objects.filter(pk=row.pk).update(**updates)


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        ("archerysettings", "0004_encrypt_zap_api"),
        ("findings", "0003_alter_scannerconfig_credentials"),
        ("jiraticketing", "0003_alter_jirasetting_jira_password_and_more"),
        ("webscanners", "0031_alter_cookie_db_cookie"),
    ]

    operations = [
        migrations.RunPython(encrypt_credentials, decrypt_credentials),
    ]
