"""Helpers for single-use secrets (invite / password-reset tokens).

Only a SHA-256 digest of the token is stored, so a database read does not
yield usable reset links. The raw value exists only in the emailed link.
"""

import hashlib
import hmac


def hash_token(raw_token):
    return hashlib.sha256(str(raw_token).encode("utf-8")).hexdigest()


def token_matches(stored_hash, supplied_token):
    """Constant-time comparison of a supplied token to the stored digest."""
    if not stored_hash or not supplied_token:
        return False
    return hmac.compare_digest(stored_hash, hash_token(supplied_token))
