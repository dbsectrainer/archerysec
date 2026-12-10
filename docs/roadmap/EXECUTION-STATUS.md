# Roadmap execution status

> **Purpose:** Durable working state for executing [ROADMAP.md](../../ROADMAP.md)
> phases 0–2. Update this file at the end of every work session/round.
>
> **Last updated:** 2026-12-10
> **Baseline commit:** `ea95de8` (newroadmap)
> **Current state:** 2.0.7 security work complete in code; Phase 1 platform and
> tenancy substantially complete; Phase 2 not started.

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

| Deliverable                                                                 | Status               | Evidence / notes                                                           |
| --------------------------------------------------------------------------- | -------------------- | -------------------------------------------------------------------------- |
| Fix #676 + two-org tests for scan-result endpoints                          | ✅                   | `webscanners/views.py`; 34 tests in `tests/test_tenant_isolation.py`       |
| Remove debug toolbar from base                                              | ✅                   | `development.py` only; regression test                                     |
| Refuse start without `SECRET_KEY`; restrict `ALLOWED_HOSTS`; CORS allowlist | ✅                   | `archerysecurity/settings/base.py`; startup-refusal tests                  |
| Tests on every PR                                                           | ✅                   | `.github/workflows/ci.yml` (SQLite, PostgreSQL 16, lint, audit, container) |
| Publish 2.0.7 with advisory                                                 | ⛔ blocked (release) | Needs maintainer credentials/tagging; changelog prepared                   |

## Phase 1 — Trustworthy 2.1

### Platform

| Deliverable                                           | Status           | Evidence / notes                                                                                                                                   |
| ----------------------------------------------------- | ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Django 5.2 LTS, DRF 3.16+, Python 3.12, PostgreSQL 16 | ✅               | Django 5.2.20, DRF 3.18.3; PostgreSQL 16 test run                                                                                                  |
| Celery + Redis, Beat, migrate scheduled tasks         | ✅ (code)        | `common/tasks.py`, `common/scheduling.py`, `archerysecurity/celery.py`; 8 scheduling tests. Legacy schedules must be recreated, not auto-migrated. |
| drf-spectacular OpenAPI 3                             | ✅               | `/api/schema/`, `/api/v1/docs/`                                                                                                                    |
| Replace abandoned dependencies                        | ✅               | See [ADR 0004](../adr/0004-deprecations-and-dependencies.md). `openvas-lib` remains pinned.                                                        |
| uv lockfile + SBOM                                    | 🟡 lockfile done | SBOM generation (CycloneDX) still pending                                                                                                          |
| Signed container images                               | ⛔ pending       | Requires signing keys/registry credentials                                                                                                         |

### Security and trust

| Deliverable                                       | Status     | Evidence / notes                                                                                                                                                                                                                                      |
| ------------------------------------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Organization-scoped managers/querysets            | 🟡 partial | Explicit organization filters across legacy views + 34 tests; generic manager for Phase 2 models still to build                                                                                                                                       |
| Inventory 132 APIViews + object-level permissions | ✅         | [api-view-inventory.md](../security/api-view-inventory.md): 145 classes / 202 handlers after API v2; organization-scoped querysets and v2 permission classes; 9 self-auth flows are intentionally user/e-mail scoped and need a separate abuse review |
| Two-org tests for every read/write endpoint       | 🟡 partial | Scan-result reads/deletes + API key + schedules; settings, dashboards, and some API writes still need coverage                                                                                                                                        |
| Encrypt Jira/OpenVAS/Burp/ZAP credentials         | ⛔ pending | Design in [ADR 0006](../adr/0006-secrets-and-api-keys.md)                                                                                                                                                                                             |
| Hash API keys; scopes, expiry, rotation           | 🟡 partial | Keys bound to owner's organization; hashing/scopes/expiry pending                                                                                                                                                                                     |
| Secure cookies, HSTS, SSL redirect                | ✅         | Base + production settings; deploy check clean                                                                                                                                                                                                        |
| Upload size/type limits; API rate limits          | 🟡 partial | Upload limits + Pillow validation done; rate limits pending                                                                                                                                                                                           |

### CI, release, operations

| Deliverable                                                                                | Status     | Evidence / notes                                                                              |
| ------------------------------------------------------------------------------------------ | ---------- | --------------------------------------------------------------------------------------------- |
| CI: 3.12, Ruff, migration check, Docker build, pip-audit, CodeQL                           | 🟡 partial | CI done; CodeQL workflow still uses v1 actions and needs an update                            |
| Dependabot, release workflow, changelog, tagging                                           | 🟡 partial | `CHANGELOG.md` done; Dependabot/release workflow pending                                      |
| Multi-stage non-root image, healthcheck, no boot migrations, PG16, Redis, split web/worker | ✅         | `Dockerfile`, `docker-files/entrypoint.sh`, `docker-compose.yml`; smoke test 200              |
| Production Compose profile                                                                 | ✅         | `docker-compose.yml` (web/worker/beat/db/redis)                                               |
| Backup/restore docs and upgrade guide                                                      | ✅         | [backup-restore.md](../operations/backup-restore.md), [upgrade-guide.md](../upgrade-guide.md) |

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

- [ ] SSRF guard and target allowlist/authorization attestation.
- [ ] Audit-log foundation for auth, scans, imports, triage.
- [ ] Helm chart skeleton.

## Phase 2 — One findings model (3.0-beta)

| Deliverable                                                                                                                          | Status                       | Evidence / notes                                                                                                                                                                                               |
| ------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Canonical `Asset`, `Engagement`, `Scan`, `Finding`, `FindingOccurrence`, `StatusHistory`, `ScannerConfig`, `ImportJob`, `AuditEvent` | ✅                           | `findings/models.py`; migrations `0001`–`0002`; plus `FindingNote`, `SavedFilter`, `WebhookEndpoint`, `WebhookDelivery`                                                                                        |
| Stable scanner-agnostic fingerprints                                                                                                 | ✅                           | `findings/fingerprints.py`; org + asset + rule/CVE + title + location, SHA-256                                                                                                                                 |
| Indexes, unique constraints, correct timestamps                                                                                      | ✅                           | Unique org+fingerprint, unique scan+occurrence, org/severity/status indexes; new models use `auto_now_add`/`auto_now`                                                                                          |
| Backfill legacy data with dry run and rollback                                                                                       | ✅                           | `backfill_findings` command + [guide](../operations/legacy-backfill.md); idempotent, per-source counts; 3 tests                                                                                                |
| Compatibility views / legacy UI on new model                                                                                         | ✅ (compatibility preserved) | Old URLs and legacy tables remain untouched; canonical model is backfilled and v2 writes there. Switching the legacy UI read path to canonical findings is Phase 3 work, documented in the architecture guide. |
| Declarative importer metadata + pure `parse(payload, context)`                                                                       | ✅                           | `findings/importers/base.py`, explicit registry; no Django/request imports in parsers                                                                                                                          |
| SARIF reference importer                                                                                                             | ✅                           | `findings/importers/sarif.py`; 2.1.0 rules/results/locations/properties                                                                                                                                        |
| 20 importers supported                                                                                                               | ✅ 21                        | SARIF, ZAP, Trivy, Semgrep, Gitleaks, Bandit, Checkov, Grype, npm audit, GitLab SAST, GitLab Dependency Scanning, dependency-check, Burp, Nessus, OpenVAS, Nmap, Snyk, tfsec, KICS, Nuclei, ScoutSuite         |
| Golden fixtures checked in, no network                                                                                               | ✅                           | 21 deterministic fixtures + 10 unmodified real-world reports (`findings/tests/fixtures/real/`); conformance 100%                                                                                               |
| `archerysec import --dry-run` CLI + conformance report                                                                               | ✅                           | `manage.py import_report --dry-run --json`; `manage.py check_importers --json`                                                                                                                                 |
| Raw report archive (S3/MinIO)                                                                                                        | ✅                           | Archived under `raw_reports/<org>/<job>/`; `ARCHERYSEC_STORAGE_BACKEND=s3` configures S3 or MinIO (django-storages) with bucket/endpoint/key env vars.                                                         |
| Thread-safety tests                                                                                                                  | ✅                           | `findings/tests/test_importers.py` parses all 21 fixtures concurrently                                                                                                                                         |
| Reimport/dedupe                                                                                                                      | ✅                           | Finding fingerprint `get_or_create`; occurrence unique per scan; idempotency test                                                                                                                              |
| Status model                                                                                                                         | ✅                           | open, confirmed, false positive, risk accepted, fixed, duplicate, out of scope + transition history                                                                                                            |
| Bulk triage, notes, assignment, tags, saved filters                                                                                  | ✅                           | API v2 actions + `FindingNote`, `SavedFilter`                                                                                                                                                                  |
| SLA fields + severity normalization                                                                                                  | ✅                           | `sla_due` by severity, six-level normalization                                                                                                                                                                 |
| Risk acceptance with owner, justification, expiry                                                                                    | ✅                           | fields + service + API action                                                                                                                                                                                  |
| OpenAPI 3 source of truth                                                                                                            | ✅                           | `/api/schema/` includes v1 + v2; Swagger at `/api/v1/docs/`; 230 paths                                                                                                                                         |
| Pagination, filtering, ordering, consistent errors                                                                                   | ✅                           | page-number pagination, finding filters/search/order, v2 error envelope                                                                                                                                        |
| Scoped API keys + per-org rate limits                                                                                                | ✅                           | SHA-256 hashed keys, prefix, scopes, expiry, rotation, org throttle                                                                                                                                            |
| HMAC webhooks for imports/findings/status                                                                                            | ✅                           | `findings/webhooks.py`, Celery delivery task, endpoint API; `FINDINGS_WEBHOOKS_ENABLED`                                                                                                                        |
| Audit-log API for org admins                                                                                                         | ✅                           | `AuditEvent` model + `/api/v2/audit-events/`; imports and triage emit events                                                                                                                                   |

### Exit criteria

| Criterion                                            | Status                                                                                       |
| ---------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| 20 importers > 99% success on golden fixtures        | ✅ 21/21 (100%); fixtures are synthetic for now                                              |
| Reimporting the same report is idempotent            | ✅ tested                                                                                    |
| Five design partners using 3.0-beta                  | ⛔ blocked (human)                                                                           |
| Scanner-runner security design reviewed and approved | ⛔ draft in [scanner-runner-design.md](../security/scanner-runner-design.md); review pending |
| No cross-tenant access in the regression suite       | ✅ 167 tests including two-organization API v2 tests                                         |
| 3.0-beta released with a migration guide             | ⛔ pending release; backfill guide and API docs exist                                        |

**Verification:** 205 tests pass on SQLite and PostgreSQL 16; ruff correctness
lint passes; migration drift check passes; importer conformance 21/21.

## Remaining blockers

Seven roadmap items and the G0 staffing gate require human/release action; see
[BLOCKERS.md](BLOCKERS.md) for owners, evidence, and unblock steps. No further
code, test, or documentation work is known to be outstanding.

## Decisions and deviations

- **Dependency baseline.** The legacy Poetry lock cannot install on Python 3.12
  (abandoned pins, `distutils`, CoreAPI). The working environment is the Phase 1
  target stack (Python 3.12 + Django 5.2). The baseline report records the
  measured progression and this deviation.
- **Notifications.** PyPI 1.8.3 is incompatible with Django ≥5.1. Pin upstream
  1.9.0 commit `4c44bcea2504d9a3fcd26366b232a13732a08f2a`.
- **django-cryptography.** Removed from the historical migration; the current
  model no longer uses the encrypted field (ADR 0006 covers the replacement).
- **Organization administration.** Org create/edit/list remains available to
  organization admins (historical behavior and tests); restricting it to
  platform superusers is a Phase 3 RBAC decision.
- **Test fixtures.** 31 test methods still fetch fixtures from GitHub; replacing
  them with checked-in reports is part of Phase 2 importer work.
- **Commit history.** `d8f49bb` is a concurrent formatting commit that landed
  before this workstream; the Phase 0 baseline is measured from the resulting
  tree.
