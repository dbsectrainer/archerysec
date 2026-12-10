# Changelog

All notable changes to ArcherySec are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use
[Semantic Versioning](https://semver.org/).

## [Unreleased] — 3.0-beta

### Added

- SSRF-aware scanner target policy: metadata/loopback/private targets are
  blocked by default, with `ARCHERYSEC_ALLOW_PRIVATE_TARGETS` and
  `ARCHERYSEC_TARGET_ALLOWLIST`; blocked and launched scans emit audit events.
- Audit events for password login/logout, scan launches, and blocked targets.
- Helm chart skeleton (web/worker/beat/service/ingress/SA/PVC) with external
  PostgreSQL/Redis and an existing-secret contract.
- Canonical findings model: `Asset`, `Engagement`, `Scan`, `Finding`,
  `FindingOccurrence`, `StatusHistory`, `ScannerConfig`, `ImportJob`,
  `AuditEvent`, `FindingNote`, `SavedFilter`, and HMAC webhook endpoints.
- Stable scanner-agnostic SHA-256 fingerprints, organization-scoped unique
  constraints, and severity normalization.
- Importer SDK v2 with declarative metadata, pure `parse(payload, context)`
  functions, an explicit registry, and 21 supported importers: SARIF, ZAP,
  Trivy, Semgrep, Gitleaks, Bandit, Checkov, Grype, npm audit, GitLab SAST,
  GitLab Dependency Scanning, OWASP dependency-check, Burp, Nessus, OpenVAS,
  Nmap, Snyk, tfsec, KICS, Nuclei, and ScoutSuite.
- Checked-in golden fixtures (21 deterministic + 10 unmodified real-world
  reports) and `manage.py check_importers` conformance report (21/21, 100%).
- `manage.py import_report` with `--dry-run`, JSON output, importer listing,
  and raw-report archiving through Django storage.
- `manage.py backfill_findings` with per-source dry runs, idempotent
  canonical scans, deterministic occurrences, and a rollback guide.
- API v2: assets, engagements, scans, findings (filters/search/ordering),
  triage transitions, bulk status, notes, risk acceptance, import jobs,
  importers, saved filters, audit events, and webhook endpoints.
- Hashed API keys with prefix display, scopes, expiry, rotation, and
  per-organization rate limits.
- HMAC-signed webhooks for import and finding status events.
- Audit events for imports, finding status changes, notes, risk acceptance,
  and queued webhooks.
- Consistency error envelope and paginated responses for API v2.

### Changed

- Legacy result tables remain for compatibility; new imports write to the
  canonical model. Backfill copies historical rows into it.
- `DEFAULT_VERSIONING_CLASS` removed; API versions are explicit URL prefixes.

### Upgrade notes

Run `manage.py backfill_findings --organization <id> --dry-run` before the
real backfill. Existing API keys keep working; rotate them to receive a hashed
key with a one-time reveal. See [docs/operations/legacy-backfill.md](docs/operations/legacy-backfill.md).

## [Unreleased] — 2.1.0

### Security

- Encrypt scanner, ZAP, Burp, OpenVAS, Arachni, cookie, and Jira credentials at
  rest with Fernet; migrate legacy signed/plaintext values and support key
  rotation through `ARCHERYSEC_SECRETS_KEY(S)`.
- Hash API keys at rest with a display prefix, scopes, expiry, and rotation.
- Fix cross-organization IDOR in `WebScanVulnList` (#676); the scan must now
  belong to the caller's organization and a missing or foreign scan returns 404.
- Remove the debug toolbar from base settings and middleware; it is available
  only in `archerysecurity.settings.development`.
- Refuse to start without an explicit `DJANGO_SECRET_KEY`; remove the `"SET ME"`
  fallback and wildcard `ALLOWED_HOSTS`.
- Replace allow-all CORS with `DJANGO_CORS_ALLOWED_ORIGINS`.
- Enable secure cookies, HSTS, referrer policy, and clickjacking protection
  outside debug; production settings enable HTTPS redirect by default.
- Scope notifications to the recipient; deleting notifications no longer
  affects other users.
- Bind API keys to their owning organization; a logged-in user cannot present
  another tenant's key.
- Scope users, organizations, scanner settings, schedules, cookies, excluded
  URLs, pentest, Nikto, compliance, and cloud findings by organization.
- Validate profile images by decoding content with Pillow and enforce an
  upload size limit instead of trusting file extensions/magic bytes.
- Rate-limit authentication/recovery endpoints and stop disclosing account
  existence or password-reset/activation links when e-mail delivery fails.
- Add two-organization regression tests for scan-result reads and writes.

### Added

- Celery + Redis worker and Celery Beat scheduler with database-backed
  `PeriodicTask` entries for ZAP/Burp and OpenVAS schedules.
- `bootstrap_admin` management command; it requires an explicit strong password
  and is idempotent.
- drf-spectacular OpenAPI 3 schema at `/api/schema/` and Swagger UI at
  `/api/v1/docs/`.
- Reproducible `uv.lock` and Python 3.12 project metadata.
- Multi-stage, non-root Docker image with healthcheck and web/worker/beat
  entrypoint; PostgreSQL 16 + Redis 7 Compose stack.
- CI on pull requests: SQLite and PostgreSQL 16 tests, migration drift, ruff,
  pip-audit, and a container smoke test.
- Phase 0 artifacts: baseline report, ADRs, governance inventory, issue
  triage, design-partner kit, quickstart, supported-versions matrix,
  architecture overview, upgrade guide, and backup/restore guide.
- APIView inventory generator (`scripts/audit_api_views.py`).

### Changed

- Python 3.12, Django 5.2 LTS, DRF 3.16+.
- `django-notifications-hq` pinned to upstream 1.9.0 (Django 5.2 / Python 3.12
  compatible).
- `setup.sh` and `run.sh` use `uv`; `makemigrations` is no longer run at
  container startup.
- Static assets are collected from `templates/static` during the image build.
- Test settings are offline and deterministic (`archerysecurity.settings.test`).

### Removed

- `django-background-tasks`, CoreAPI/`include_docs_urls`, `django-cryptography`
  from migrations, `python-magic`, unused legacy PDF/S3 dependencies, and the
  old Poetry lockfile.
- Weak default administrator password and `initadmin` behavior (now a
  deprecated alias for `bootstrap_admin`).

### Fixed

- Malformed multi-line Django template tags, missing scanner template filters,
  stale parser keys in tests, missing legacy base templates, and broken URL
  names.
- Debug toolbar permission error and duplicate/invalid `USE_L10N` setting.
- Scheduled-scan forms submitted the wrong project identifier and referenced an
  undefined background-task API.
- Pentest edit form read `vuln_id` from the query string in a POST handler.

### Upgrade notes

See [docs/upgrade-guide.md](docs/upgrade-guide.md). Back up the database first.
The legacy background-task schedules are not migrated automatically; recreate
schedules so they receive Celery Beat entries.

## [2.0.6] — 2024-05-31

Last release before the 2.1 modernization. See GitHub releases.
