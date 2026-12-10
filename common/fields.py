"""Model fields that transparently encrypt text values at rest."""

from django.db import models

from common.encryption import decrypt_value, encrypt_value


class EncryptedTextField(models.TextField):
    description = "Text encrypted at rest with Fernet"

    def from_db_value(self, value, expression, connection):
        return decrypt_value(value)

    def get_prep_value(self, value):
        value = super().get_prep_value(value)
        return encrypt_value(value)

    def deconstruct(self):
        name, path, args, kwargs = super().deconstruct()
        path = "common.fields.EncryptedTextField"
        return name, path, args, kwargs
