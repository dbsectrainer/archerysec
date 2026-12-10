"""Encrypt webhook signing secrets at rest."""

from django.db import migrations

import common.fields


def encrypt_existing_secrets(apps, schema_editor):
    """Rewrite each secret through the field, which encrypts on write.

    Legacy plaintext rows are read as-is and stored encrypted; rows that are
    already encrypted are decrypted and re-encrypted unchanged in effect.
    """
    WebhookEndpoint = apps.get_model("findings", "WebhookEndpoint")
    for row in WebhookEndpoint.objects.all().iterator():
        WebhookEndpoint.objects.filter(pk=row.pk).update(secret=row.secret)


class Migration(migrations.Migration):

    dependencies = [
        ("findings", "0004_audit_action_choices"),
    ]

    operations = [
        migrations.AlterField(
            model_name="webhookendpoint",
            name="secret",
            field=common.fields.EncryptedTextField(),
        ),
        # Reverse is a no-op: decrypting on downgrade would put secrets back
        # into plaintext, and the field still reads legacy plaintext values.
        migrations.RunPython(encrypt_existing_secrets, migrations.RunPython.noop),
    ]
