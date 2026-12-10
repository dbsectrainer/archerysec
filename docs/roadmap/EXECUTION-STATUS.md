# Roadmap execution status

> **Purpose:** Durable working state for executing [ROADMAP.md](../../ROADMAP.md)
> phases 0–2. Update this file at the end of every work session/round.
>
> **Last updated:** 2026-12-10
> **Baseline commit:** `ea95de8` (newroadmap)
> **Current state:** Phases 0–2 implemented in code on the 2.1/3.0-beta tree.
> A follow-up review (branch `fix/tenant-isolation-review`) closed the
> cross-tenant gaps it found and corrected overclaimed rows below. Remaining
> known gaps are listed under [Known gaps](#known-gaps-not-closed). Nothing has
> been released or tagged.

## How to run

```bash
# one-time
./setup.sh                 # Python 3.12 + uv, creates .env, installs lockfile

# checks (offline)
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test uv run python manage.py check
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test uv run python manage.py test
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test uv run python manage.py makemigrations --check --dry-run
uv run ruff check .

# PostgreSQL 16
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test_postgres \
  DB_HOST=127.0.0.1 DB_PORT=5432 DB_NAME=archerysec DB_USER=archerysec \
  DB_PASSWORD=archerysec uv run python manage.py test

# production checks
DJANGO_SETTINGS_MODULE=archerysecurity.settings.production \
  DJANGO_SECRET_KEY=<long-random> DJANGO_ALLOWED_HOSTS=example.com \
  uv run python manage.py check --deploy

# containers
docker compose up --build -d
bash integration-test.sh
```

## Phase 0 — Baseline and decision

| Deliverable                                                          | Status              | Evidence / notes                                                                                                                                           |
| -------------------------------------------------------------------- | ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Reproducible dev environment (Python 3.12, lockfile, `.env.example`) | ✅                  | `pyproject.toml`, `uv.lock`, `.env.example`, `setup.sh`; clean `uv sync --frozen` verified                                                                 |
| Full test-suite baseline report                                      | ✅                  | [2026-12-10-baseline.md](../reports/2026-12-10-baseline.md): 72→124 tests, 0 failures; SQLite and PostgreSQL 16                                            |
| `pip-audit`, `check --deploy`, Docker build, startup timing          | ✅                  | No known vulns (notifications fork unaudited by PyPI); deploy check 0 issues; image built 591 MB; startup check 0.49 s                                     |
| Triage all 33 open issues                                            | ✅ (proposed)       | [issue-triage.md](issue-triage.md); labels/milestones in [labels-and-milestones.md](labels-and-milestones.md). Not applied to GitHub (needs write access). |
| ADRs: positioning, tenancy, scanners, deprecations, frontend         | ✅                  | [docs/adr/](../adr/) — 6 ADRs including secrets/API keys                                                                                                   |
| Governance inventory                                                 | ✅                  | [governance.md](../governance.md); public assets verified, account/trademark items marked unverified                                                       |
| Recruit 5 design partners / ≥3 interviews                            | ⛔ blocked (human)  | [design-partners kit](../design-partners/README.md); no interviews performed                                                                               |
| GitHub Projects, labels, milestones                                  | 🟡 definitions done | [labels-and-milestones.md](labels-and-milestones.md); creation requires repo admin                                                                         |
| G0: ≥2 maintainers + 1 reviewer committed                            | ⛔ blocked (human)  | Roster in [governance.md](../governance.md) is empty                                                                                                       |
| G0: strategy signed off                                              | ⛔ blocked (human)  | Roadmap status remains "Draft for maintainer sign-off"                                                                                                     |

## Security patch 2.0.7

| Deliverable                                                                 | Status               | Evidence / notes                                                                                                                                                                                                                                   |
| --------------------------------------------------------------------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Fix #676 + two-org tests for scan-result endpoints                          | ✅                   | `webscanners/views.py`; `tests/test_tenant_isolation.py` (54 tests). Follow-up review also closed the Burp/Arachni `export` views, org-management, scanner-settings save/load and email-recipient leaks: `tests/test_tenant_isolation_settings.py` |
| Remove debug toolbar from base                                              | ✅                   | `development.py` only; regression test                                                                                                                                                                                                             |
| Refuse start without `SECRET_KEY`; restrict `ALLOWED_HOSTS`; CORS allowlist | ✅                   | `archerysecurity/settings/base.py`; startup-refusal tests                                                                                                                                                                                          |
| Tests on every PR                                                           | ✅                   | `.github/workflows/ci.yml` on Python 3.12 (SQLite, PostgreSQL 16, lint, audit, container); not 3.10/3.11 as originally planned                                                                                                                     |
| Publish 2.0.7 with advisory (**dropped**; advisories ship with 2.1.0, see [drafts](../releases/2.1.0-advisory.md))                                                 | ⛔ blocked (release) | Needs maintainer credentials/tagging; changelog prepared                                                                                                                                                                                           |

## Phase 1 — Trustworthy 2.1

### Platform

| Deliverable                                           | Status           | Evidence / notes                                                                                                                                   |
| ----------------------------------------------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Django 5.2 LTS, DRF 3.16+, Python 3.12, PostgreSQL 16 | ✅               | Django 5.2.20, DRF 3.18.3; PostgreSQL 16 test run                                                                                                  |
| Celery + Redis, Beat, migrate scheduled tasks         | ✅ (code)        | `common/tasks.py`, `common/scheduling.py`, `archerysecurity/celery.py`; 8 scheduling tests. Legacy schedules must be recreated, not auto-migrated. |
| drf-spectacular OpenAPI 3                             | ✅               | `/api/schema/`, `/api/v1/docs/`                                                                                                                    |
| Replace abandoned dependencies                        | ✅               | See [ADR 0004](../adr/0004-deprecations-and-dependencies.md). `openvas-lib` remains pinned.                                                        |
| uv lockfile + SBOM                                    | ✅               | `uv.lock`; `scripts/generate_sbom.sh` (CycloneDX) uploaded by CI. Stale `poetry.lock` removed                                                      |
| Signed container images                               | 🟡 workflow only | `release.yml` does keyless cosign signing + provenance; it has not run on a tag. Base images are tag-pinned, not digest-pinned                     |

### Security and trust

| Deliverable                                       | Status     | Evidence / notes                                                                                                                                                                                                                                      |
| ------------------------------------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Organization-scoped managers/querysets            | 🟡 partial | Explicit organization filters across legacy views + 34 tests; generic manager for Phase 2 models still to build                                                                                                                                       |
| Inventory 132 APIViews + object-level permissions | ✅         | [api-view-inventory.md](../security/api-view-inventory.md): 145 classes / 202 handlers after API v2; organization-scoped querysets and v2 permission classes; 9 self-auth flows are intentionally user/e-mail scoped and need a separate abuse review |
| Two-org tests for every read/write endpoint       | 🟡 partial | Scan results, API keys, schedules, settings, org management, email, v2 actions. CI/CD policy endpoints and some dashboards still lack two-org tests                                                                                                   |
| Encrypt Jira/OpenVAS/Burp/ZAP credentials         | ✅         | Fernet `EncryptedTextField` + data migration (`common/migrations/0001`); webhook signing secrets encrypted by `findings/0005`                                                                                                                         |
| Hash API keys; scopes, expiry, rotation           | ✅         | SHA-256 at rest, prefix, expiry, rotation (can reset expiry). Plaintext lookup removed; v1 enforces `v1:read`/`v1:write` for scoped keys (empty scopes = legacy full access); failed-key lockout per client address                                   |
| Secure cookies, HSTS, SSL redirect                | ✅         | Base + production settings; deploy check clean                                                                                                                                                                                                        |
| Upload size/type limits; API rate limits          | ✅         | `ARCHERYSEC_MAX_UPLOAD_SIZE` enforced on HTML and v1 report upload (`common/uploads.py`); default `V1RateThrottle` (`V1_RATE_LIMIT`, per user/IP) plus v2/auth throttles                                                                              |

### CI, release, operations

| Deliverable                                                                                | Status     | Evidence / notes                                                                                                   |
| ------------------------------------------------------------------------------------------ | ---------- | ------------------------------------------------------------------------------------------------------------------ |
| CI: 3.12, Ruff, migration check, Docker build, pip-audit, CodeQL                           | 🟡 partial | CI done; CodeQL workflow still uses v1 actions and needs an update                                                 |
| Dependabot, release workflow, changelog, tagging                                           | 🟡 partial | Dependabot, `release.yml` and `CHANGELOG.md` exist; no 2.0.7/2.1 tag has been cut                                  |
| Multi-stage non-root image, healthcheck, no boot migrations, PG16, Redis, split web/worker | ✅         | `Dockerfile`, `docker-files/entrypoint.sh`, `docker-compose.yml`; smoke test 200                                   |
| Production Compose profile                                                                 | ✅         | Single `docker-compose.yml` (web/worker/beat/db/redis) running `settings.production`; there is no separate profile |
| Backup/restore docs and upgrade guide                                                      | ✅         | [backup-restore.md](../operations/backup-restore.md), [upgrade-guide.md](../upgrade-guide.md)                      |

### Documentation

| Deliverable                   | Status     | Evidence / notes                                                 |
| ----------------------------- | ---------- | ---------------------------------------------------------------- |
| Five-minute quickstart        | ✅         | [quickstart.md](../quickstart.md)                                |
| Supported versions matrix     | ✅         | [supported-versions.md](../supported-versions.md)                |
| Security policy               | ✅         | [SECURITY.md](../../SECURITY.md) rewritten                       |
| Architecture overview         | ✅         | [architecture.md](../architecture.md)                            |
| Correct Python version drift  | ✅         | README, docs index/install, setup.sh, Docker, CI                 |
| Remove EOL OpenVAS references | 🟡 partial | Scanner setup sections in README still need a compatibility pass |

### Mid-phase gate (Week 6)

| Criterion                                       | Status                                   |
| ----------------------------------------------- | ---------------------------------------- |
| Django upgrade spike passes the suite           | ✅ 124 tests on SQLite and PostgreSQL 16 |
| Tenant-isolation pattern proven on ≥3 endpoints | ✅ 34 tests, multiple apps               |
| Data migration estimated ±30%                   | ⛔ pending (Phase 2 design)              |
| Five design-partner interviews                  | ⛔ blocked (human)                       |
| Go/no-go recommendation                         | ⛔ pending (human)                       |

### Exit criteria

| Criterion                                           | Status                                                                                   |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Clean-machine compose to first finding < 10 minutes | 🟡 path documented and container smoke-tested; end-to-end timing on a clean host pending |
| Zero critical/high dependency vulnerabilities       | ✅ `pip-audit` no known vulns; ⚠ notifications fork not in advisory DB                   |
| Cross-tenant regression suite green                 | ✅                                                                                       |
| 2.1 released with advisory and upgrade notes        | ⛔ pending release                                                                       |

### Deferred to 2.2

- [x] SSRF guard and target allowlist: scanner launchers, scheduled scans and
      webhook receivers. No authorization-attestation step exists yet; DNS is
      resolved at check time (rebinding is not fully closed).
- [x] Audit-log foundation: auth, scans, imports, triage, organization, API key,
      settings and user-invite events.
- [x] Helm chart skeleton (`deploy/helm/archerysec`).

## Phase 2 — One findings model (3.0-beta)

| Deliverable                                                                                                                          | Status                  | Evidence / notes                                                                                                                                                                                                        |
| ------------------------------------------------------------------------------------------------------------------------------------ | ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Canonical `Asset`, `Engagement`, `Scan`, `Finding`, `FindingOccurrence`, `StatusHistory`, `ScannerConfig`, `ImportJob`, `AuditEvent` | ✅                      | `findings/models.py`; migrations `0001`–`0002`; plus `FindingNote`, `SavedFilter`, `WebhookEndpoint`, `WebhookDelivery`                                                                                                 |
| Stable scanner-agnostic fingerprints                                                                                                 | ✅                      | `findings/fingerprints.py`; org + asset + rule/CVE + title + location, SHA-256                                                                                                                                          |
| Indexes, unique constraints, correct timestamps                                                                                      | ✅                      | Unique org+fingerprint, unique scan+occurrence, unique (org, importer, external id) for scans with an external id; legacy `created_time` fields moved from `auto_now` to `auto_now_add` (38 fields, per-app migrations) |
| Backfill legacy data with dry run and rollback                                                                                       | ✅                      | `backfill_findings` + `--rollback [--dry-run]` ([guide](../operations/legacy-backfill.md)). Rollback keeps triaged/shared findings and assets it did not create. Tests cover web+network sources only                   |
| Compatibility views / legacy UI on new model                                                                                         | 🟡 not implemented      | Old URLs and tables still work, but the legacy UI and upload path do **not** read the canonical model; there is no compatibility layer. Deferred                                                                        |
| Declarative importer metadata + pure `parse(payload, context)`                                                                       | ✅                      | `findings/importers/base.py`, explicit registry. `Severity` moved to `findings/severity_levels.py`; `tests/test_cli.py` proves importers load without Django's app registry                                             |
| SARIF reference importer                                                                                                             | ✅                      | `findings/importers/sarif.py`; 2.1.0 rules/results/locations/properties                                                                                                                                                 |
| 20 importers supported                                                                                                               | ✅ 21                   | SARIF, ZAP, Trivy, Semgrep, Gitleaks, Bandit, Checkov, Grype, npm audit, GitLab SAST, GitLab Dependency Scanning, dependency-check, Burp, Nessus, OpenVAS, Nmap, Snyk, tfsec, KICS, Nuclei, ScoutSuite                  |
| Golden fixtures checked in, no network                                                                                               | ✅                      | 21 synthetic + 10 real-world importer fixtures; the 27 legacy sample reports are now vendored (gzipped) in `tests/fixtures/legacy_reports/`, so the suite passes with outbound HTTP blocked                             |
| `archerysec import --dry-run` CLI + conformance report                                                                               | ✅                      | `bin/archerysec` subcommands `import`, `importers`, `check-importers`, `backfill` (on PATH in the image); wraps `import_report` / `check_importers`                                                                     |
| Raw report archive (S3/MinIO)                                                                                                        | 🟡 configured, untested | Default storage + `ARCHERYSEC_STORAGE_BACKEND=s3`; no S3/MinIO test. An archive failure is recorded in the job errors but the import still succeeds                                                                     |
| Thread-safety tests                                                                                                                  | 🟡 parse level          | All 21 parsers run concurrently; concurrent DB imports are not tested (finding/occurrence/scan uniqueness is enforced by constraints)                                                                                   |
| Reimport/dedupe                                                                                                                      | ✅                      | Finding fingerprint `get_or_create`; occurrence unique per scan; idempotency test                                                                                                                                       |
| Status model                                                                                                                         | ✅                      | open, confirmed, false positive, risk accepted, fixed, duplicate, out of scope + transition history                                                                                                                     |
| Bulk triage, notes, assignment, tags, saved filters                                                                                  | 🟡 partial              | Bulk status, notes, saved filters. Assignment/tags only via single-finding PATCH (assignee validated, no 500); saved filters are stored but not applied server-side                                                     |
| SLA fields + severity normalization                                                                                                  | ✅                      | `sla_due` by severity (fixed 7/30/90/180 days, not per-org configurable); reimport recomputes an automatic SLA on severity upgrade and preserves manual ones                                                            |
| Risk acceptance with owner, justification, expiry                                                                                    | ✅                      | Expiry is optional (permanent acceptance allowed); when set it is enforced hourly by the `expire_risk_acceptances` beat task, which reopens with history + audit. Timezone-aware `until` no longer 500s                 |
| OpenAPI 3 source of truth                                                                                                            | ✅                      | `/api/schema/` includes v1 + v2; Swagger at `/api/v1/docs/`; 230 paths                                                                                                                                                  |
| Pagination, filtering, ordering, consistent errors                                                                                   | ✅                      | page-number pagination, finding filters/search/order, v2 error envelope                                                                                                                                                 |
| Scoped API keys + per-org rate limits                                                                                                | ✅                      | SHA-256 hashed keys, prefix, scopes, expiry, rotation, org throttle                                                                                                                                                     |
| HMAC webhooks for imports/findings/status                                                                                            | ✅                      | `findings/webhooks.py`, Celery delivery; receiver URL validated at save and at delivery (SSRF guard, no redirects); secret encrypted at rest and write-only                                                             |
| Audit-log API for org admins                                                                                                         | ✅                      | `AuditEvent` model + `/api/v2/audit-events/`; imports and triage emit events                                                                                                                                            |

### Exit criteria

| Criterion                                            | Status                                                                                                               |
| ---------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| 20 importers > 99% success on golden fixtures        | 🟡 21/21 pass, but `check_importers` only asserts ≥1 finding from one fixture each; 10 of 21 have real-world samples |
| Reimporting the same report is idempotent            | ✅ tested                                                                                                            |
| Five design partners using 3.0-beta                  | ⛔ blocked (human)                                                                                                   |
| Scanner-runner security design reviewed and approved | ⛔ draft in [scanner-runner-design.md](../security/scanner-runner-design.md); review pending                         |
| No cross-tenant access in the regression suite       | ✅ two-organization tests for v1 and v2 (incl. transition/notes/risk-accept/bulk/asset/engagement/saved-filter)      |
| 3.0-beta released with a migration guide             | ⛔ pending release; backfill guide and API docs exist                                                                |

**Verification (this review):** 276 tests pass on SQLite (also with outbound HTTP
blocked); ruff, `makemigrations --check` and `check --deploy` are clean.
PostgreSQL 16 is exercised by the CI job and was not re-run in this review.

## Remaining blockers

Seven roadmap items and the G0 staffing gate require human/release action; see
[BLOCKERS.md](BLOCKERS.md) for owners, evidence, and unblock steps.

## Known gaps (not closed)

Engineering work that is **not** done, independent of the human blockers:

- Legacy UI/upload path does not read the canonical model (no compatibility
  views).
- Bulk assignment/tags; server-side application of saved filters.
- Organization-scoped managers exist only for `findings` models; legacy models
  rely on per-view filters. No DRF object-level permission classes.
- Two-org tests for CI/CD policy endpoints and some dashboards.
- Importer conformance is shallow (one assertion per synthetic fixture); only 10
  of 21 importers have real-world samples. No concurrent-DB import test.
- S3/MinIO raw archive is untested; reimport never auto-closes findings that
  disappear or reopens regressions (Phase 3 closed loop).
- SLA days are fixed, not per-organization.
- `openvas-lib` and `django-notifications-hq` remain Git pins; `jsonfield` is a
  transitive dependency. Container base images are tag-pinned, not digest-pinned.
- SSRF: no authorization-attestation step; DNS rebinding between check and use.
- Audit events are not emitted for user deletion/role changes or every settings
  path (Jira/OpenVAS are covered; check new endpoints as they are added).
- The `docs/setupGuide.md`/README OpenVAS sections still describe the legacy
  OMP (port 9390) flow.

## Decisions and deviations

- **Dependency baseline.** The legacy Poetry lock cannot install on Python 3.12
  (abandoned pins, `distutils`, CoreAPI). The working environment is the Phase 1
  target stack (Python 3.12 + Django 5.2). The baseline report records the
  measured progression and this deviation.
- **Notifications.** PyPI 1.8.3 is incompatible with Django ≥5.1. Pin upstream
  1.9.0 commit `4c44bcea2504d9a3fcd26366b232a13732a08f2a`.
- **django-cryptography.** Removed from the historical migration; the current
  model no longer uses the encrypted field (ADR 0006 covers the replacement).
- **Organization administration.** Org create/edit/list now requires a platform
  superuser (`IsSuperAdmin`). Previously any tenant Admin could list, create and
  rename every organization, which broke tenant isolation. Granular MSSP
  operator roles remain a Phase 3 RBAC item.
- **Test fixtures.** Resolved: the legacy tests now read vendored reports from
  `tests/fixtures/legacy_reports/` (helper: `tests/sample_reports.py`).
- **Reset/invite tokens.** Stored as SHA-256 digests, single-use, and validated
  with an expiry. Tokens issued before the upgrade are invalidated; users must
  request a new link.
- **Commit history.** `d8f49bb` is a concurrent formatting commit that landed
  before this workstream; the Phase 0 baseline is measured from the resulting
  tree.
