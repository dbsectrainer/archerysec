# ADR 0006: Secrets and API keys

- **Status:** Accepted (implemented)
- **Date:** 2026-12-10

## Context

Scanner, Jira, and e-mail credentials are stored in plaintext fields. API keys
are stored in plaintext and never expire. The roadmap security invariants
require encryption at rest, hashed keys, scopes, expiry, and rotation.

## Decision

- Encrypt scanner/Jira credentials with Fernet using a key from
  `ARCHERYSEC_SECRETS_KEY` (32-byte urlsafe base64). Support key rotation with
  a comma-separated key list; decrypt with any listed key and re-encrypt with
  the primary key on write.
- Store API keys as SHA-256 hashes plus a short non-secret prefix for display.
  Never store the raw key after creation.
- Add `scopes` (JSON list), `expires_at`, `last_used_at`, and `revoked_at` to
  organization API keys. Authentication checks scope and expiry.
- Migrate existing plaintext credentials in a reversible data migration:
  encrypt in place, record a migration marker, and provide a dry-run command.
- Do not log raw keys or credentials; redact query parameters in request logs.

## Implementation notes (2026-12-10)

- `common/encryption.py` implements Fernet encryption with a `fernet:` marker,
  backward-compatible plaintext reads, and comma-separated key rotation.
- `common/fields.EncryptedTextField` transparently encrypts/decrypts
  `ZapSettingsDb.zap_api`, `ArachniSettingsDb.arachni_pass`,
  `BurpSettingDb.burp_api_key`, `OpenvasSettingDb.password`,
  `jirasetting.jira_username/jira_password`, `cookie_db.cookie`, and
  `ScannerConfig.credentials`.
- Migration `common/0001_encrypt_existing_credentials` decrypts legacy Django
  `signing.dumps` Jira values before encrypting them and is reversible.
- OpenVAS no longer writes credentials to `apidata.json`.
- API keys are SHA-256 hashed with a display prefix, scopes, expiry, and
  rotation (`archeryapi/keys.py`); the legacy plaintext column is migrated and
  blanked.

## Consequences

- Losing `ARCHERYSEC_SECRETS_KEY` makes encrypted secrets unrecoverable; the
  key must be backed up separately and never committed.
- Existing API keys keep working until rotated; rotation is the migration
  path, so a forced cutover is avoided.
- Tests must cover encryption round-trips, key rotation, scope denial, and
  expiry.
