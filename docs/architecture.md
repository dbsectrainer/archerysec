# Architecture overview

**Status:** 2.1. Phase 2 adds the unified findings model and importer SDK;
Phase 3 adds the HTMX shell and scanner runner.

## Runtime

```
Browser ──HTTPS──> reverse proxy ──> web (Gunicorn/Django)
                                        │
                         ┌──────────────┼──────────────┐
                         ▼              ▼              ▼
                   PostgreSQL 16     Redis 7       object storage
                         ▲              ▲            (raw reports,
                         │              │             Phase 2)
                    Celery worker ──────┘
                         ▲
                    Celery Beat (django-celery-beat)
```

| Service    | Responsibility                                                          |
| ---------- | ----------------------------------------------------------------------- |
| `web`      | UI, API, authentication, scan scheduling, migrations                    |
| `worker`   | Scheduled scans, e-mail, imports/report processing (Phase 2)            |
| `beat`     | Fires user schedules stored as `PeriodicTask` rows every scheduler tick |
| PostgreSQL | System of record; organization is the tenant boundary                   |
| Redis      | Celery broker/result backend, not a source of truth                     |

## Multi-tenancy

Every tenant-owned row has an `organization` foreign key. Reads and writes are
filtered by the server-derived organization (`request.user.organization` or
the schedule owner for worker jobs). API keys authenticate as their owner and
are bound to that owner's organization. See
[ADR 0002](adr/0002-tenancy-model.md).

Platform-global models are an explicit allowlist: organizations, roles,
content types, permissions, sessions, Celery tables, notifications plumbing,
and static scanner issue definitions.

## Background jobs

- Settings: `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`,
  `CELERY_BEAT_SCHEDULER=django_celery_beat.schedulers:DatabaseScheduler`.
- User schedules: a legacy schedule row (organization, target, project) plus a
  `PeriodicTask` whose name is `archerysec-{web|network}-scan-<id>`.
- Execution: `common.tasks.run_web_scheduled_scan` and
  `run_network_scheduled_scan` reuse the existing launchers through a small
  `WorkerRequest` adapter.
- Do not put long-running scan execution on the web container.
- Imports are synchronous in the API process for now; move them to
  `worker` with `ImportJob` status polling before large-report production use.

## Data model (3.0-beta)

The canonical model lives in the `findings` app: `Asset`, `Engagement`, `Scan`,
`Finding`, `FindingOccurrence`, `StatusHistory`, `ScannerConfig`, `ImportJob`,
`AuditEvent`, plus notes, saved filters, and webhooks. Every row carries an
organization; findings are deduplicated by a scanner-agnostic fingerprint and
reimports are idempotent.

The six legacy result tables remain in place during the transition. The
`backfill_findings` command copies them into the canonical model with a dry
run, and the legacy HTML pages continue to read the old tables until Phase 3.
New API v2 imports write only to the canonical model. Do not build new
features against the legacy tables.

## Security invariants

- No wildcard `ALLOWED_HOSTS`, default `SECRET_KEY`, debug toolbar, or
  allow-all CORS outside debug.
- Uploads are size/type limited and validated by content.
- Scanner credentials and API keys are protected per
  [ADR 0006](adr/0006-secrets-and-api-keys.md).
- Scanner containers must never receive host-root-equivalent access without an
  approved isolation design (Phase 3).
- Authentication, imports, scans, triage, and exports emit audit events
  (Phase 2 foundation).
