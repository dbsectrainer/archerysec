"""API key generation, hashing, and rotation."""

from __future__ import annotations

import hashlib
import secrets

from archeryapi.models import OrgAPIKey


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_raw_key() -> str:
    return secrets.token_urlsafe(48)


def create_api_key(*, user, name, scopes=None, expires_at=None):
    """Create a key and return it with the raw value (shown once)."""
    raw_key = generate_raw_key()
    key_object = OrgAPIKey.objects.create(
        api_key="",
        key_hash=hash_api_key(raw_key),
        prefix=raw_key[:8],
        name=name,
        created_by=user,
        organization=user.organization,
        scopes=scopes or [],
        expires_at=expires_at,
    )
    return key_object, raw_key


def rotate_api_key(key_object, expires_at=None):
    """Replace the key material. ``expires_at`` resets the expiry when given."""
    raw_key = generate_raw_key()
    key_object.api_key = ""
    key_object.key_hash = hash_api_key(raw_key)
    key_object.prefix = raw_key[:8]
    fields = ["api_key", "key_hash", "prefix"]
    if expires_at is not None:
        key_object.expires_at = expires_at
        fields.append("expires_at")
    key_object.save(update_fields=fields)
    return raw_key
