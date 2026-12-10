"""Encryption at rest for scanner and integration credentials.

Format: ``fernet:<urlsafe-token>``. Values without the prefix are treated as
legacy plaintext so upgrades can read old rows and re-encrypt them in a data
migration. Key rotation is supported with a comma-separated key list: the
first key encrypts, all keys are tried for decryption.
"""

from __future__ import annotations

from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

PREFIX = "fernet:"


def _configured_keys() -> list[str]:
    raw = getattr(settings, "ARCHERYSEC_SECRETS_KEYS", None)
    if not raw:
        raw = getattr(settings, "ARCHERYSEC_SECRETS_KEY", "")
    if isinstance(raw, (list, tuple)):
        return [str(key).strip() for key in raw if str(key).strip()]
    return [key.strip() for key in str(raw or "").split(",") if key.strip()]


@lru_cache(maxsize=8)
def _fernets(keys: tuple[str, ...]):
    try:
        return tuple(Fernet(key.encode("utf-8")) for key in keys)
    except (ValueError, TypeError) as exc:
        raise ImproperlyConfigured(
            "ARCHERYSEC_SECRETS_KEY must be a valid Fernet key. Generate one "
            "with: python -c 'from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())'"
        ) from exc


def _fernet_set():
    keys = _configured_keys()
    if not keys:
        raise ImproperlyConfigured(
            "ARCHERYSEC_SECRETS_KEY is required to store credentials. Generate "
            "one with: python -c 'from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())'"
        )
    return _fernets(tuple(keys))


def is_encrypted(value) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def encrypt_value(value):
    if value is None or value == "":
        return value
    if is_encrypted(value):
        return value
    return PREFIX + _fernet_set()[0].encrypt(str(value).encode("utf-8")).decode("utf-8")


def decrypt_value(value):
    if value is None or value == "" or not is_encrypted(value):
        return value
    token = value[len(PREFIX):]
    for fernet in _fernet_set():
        try:
            return fernet.decrypt(token.encode("utf-8")).decode("utf-8")
        except InvalidToken:
            continue
    raise ImproperlyConfigured(
        "A stored credential cannot be decrypted with the configured "
        "ARCHERYSEC_SECRETS_KEY; check the key or key-rotation list."
    )
