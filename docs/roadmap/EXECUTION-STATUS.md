# Roadmap execution status

> **Purpose:** Durable working state for executing [ROADMAP.md](../../ROADMAP.md) phases 0–2.
> Update this file at the end of every work session/round. Do not treat unchecked
> boxes as "not started" without reading the notes column.

**Last updated:** 2026-12-10
**Environment:** macOS dev host; Python 3.12.7; venv at `.venv`; Django 5.2.x; DRF 3.16+; SQLite for tests.

## How to run (current)

```bash
# one-time
python3.12 -m venv .venv
.venv/bin/pip install -r requirements/dev.txt

# checks / tests
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test .venv/bin/python manage.py check
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test .venv/bin/python manage.py test -v 1

# migrations
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test .venv/bin/python manage.py makemigrations --check --dry-run
```

## Phase 0 — Baseline and decision

| Deliverable | Status | Evidence / notes |
| --- | --- | --- |
| Reproducible dev environment (Python 3.12, lockfile, `.env.example`) | in progress | `requirements/` + `.env.example`; uv lockfile pending |
| Full test-suite baseline report | pending | Run after Django 5.2 blockers are fixed |
| `pip-audit`, `check --deploy`, Docker build, startup timing | pending | |
| Triage all open issues (labels/milestones) | pending | Script + report to be added |
| ADRs: positioning, tenancy, scanners, deprecations, frontend | pending | `docs/adr/` |
| Governance inventory | pending | `docs/governance.md` |
| Design-partner interviews (≥3) | blocked (human) | Cannot be performed by an agent |
| GitHub Projects/labels/milestones | pending | Definitions in `docs/roadmap/tracking.md`; creation needs org rights |

## 2.0.7 — Security patch

| Deliverable | Status | Evidence / notes |
| --- | --- | --- |
| Fix #676 (cross-org IDOR in `WebScanVulnList`) | done (code) | Organization filter + 404; regression tests below |
| Two-organization regression tests for scan-result endpoints | in progress | Test module `tests/test_tenant_isolation.py` |
| Remove debug toolbar from base settings/middleware | done | Moved to `development.py` only |
| Refuse start without `SECRET_KEY` | done | `base.py` raises `ImproperlyConfigured` when not debug |
| Restrict `ALLOWED_HOSTS` | done | Env-driven, no `*` |
| Replace CORS allow-all with allowlist | done | Env-driven `CORS_ALLOWED_ORIGINS` |
| Tests on every PR (Python 3.10/3.11 matching current pins) | pending | `.github/workflows/ci.yml` (target 3.12 after Phase 1) |
| Publish 2.0.7 with security advisory | blocked (release) | Needs maintainer credentials/tagging |

## Phase 1 — Trustworthy 2.1

(Status table added when work starts; see roadmap section for the full checklist.)

## Phase 2 — One findings model (3.0-beta)

(Status table added when work starts.)

## Decisions and deviations

- **Dependency baseline.** The legacy Poetry lock cannot install on Python 3.12
  (abandoned pins, `distutils`, CoreAPI). The working environment is therefore the
  Phase 1 target stack (Python 3.12 + Django 5.2). The Phase 0 baseline report
  records this as a deviation and documents the pre-upgrade facts from git history.
- **`django-notifications-hq`.** PyPI 1.8.3 is incompatible with Django ≥5.1
  (`index_together`, `distutils`). We pin the upstream 1.9.0 commit
  `4c44bcea2504d9a3fcd26366b232a13732a08f2a`, which supports Django 5.2.
- **`django-cryptography`.** Removed from the historical `networkscanners/0001`
  migration (the model field is no longer present in the current models); see ADR
  on secrets.
