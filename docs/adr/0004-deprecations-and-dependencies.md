# ADR 0004: Deprecations and dependency replacements

- **Status:** Accepted
- **Date:** 2026-12-10

## Context

The 2.0.6 tree pins abandoned or end-of-life dependencies and tooling. The
Django 5.2 upgrade and the security patch require replacements rather than
patching dead packages.

## Decision

| Retired                                                                                                       | Replacement                                                                  | Notes                                                                                       |
| ------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `django-background-tasks`                                                                                     | Celery 5 + Redis + Celery Beat (`django-celery-beat`)                        | Scheduled scans are stored as `PeriodicTask` rows and dispatched by `common.tasks`.         |
| CoreAPI / `include_docs_urls`                                                                                 | drf-spectacular OpenAPI 3                                                    | Swagger UI at `/api/v1/docs/`, schema at `/api/schema/`.                                    |
| `django-debug-toolbar` in base                                                                                | Development-only settings                                                    | Removed from base apps/middleware and the production image.                                 |
| `django-cryptography`                                                                                         | Removed from the historical migration; secrets migration tracked in ADR 0006 | The current model no longer uses the encrypted field.                                       |
| `jsonfield` direct dependency                                                                                 | Django `JSONField` / transitive only                                         | Not imported by application code.                                                           |
| `django-s3-storage`, `boto3`, legacy PDF stack (`django-easy-pdf`, `xhtml2pdf`, `reportlab`, `PyPDF2/PyPDF3`) | Removed from dependencies                                                    | No application imports remain; Phase 3 introduces WeasyPrint for reporting.                 |
| `python-magic`                                                                                                | Pillow content validation                                                    | Removes the native libmagic runtime dependency for profile uploads.                         |
| `django-notifications-hq` 1.8.3                                                                               | Upstream `django-notifications` 1.9.0 pinned by commit                       | 1.8.3 uses `distutils` and `index_together`, both incompatible with Python 3.12/Django 5.2. |
| Poetry 1.6 + stale lock                                                                                       | `uv` + `uv.lock`, Python 3.12                                                | Reproducible, fast, and works in the multi-stage image.                                     |
| `openvas-lib` floating Git dependency                                                                         | Pinned commit                                                                | Still retained for legacy OMP; replacement tracked in ADR 0003.                             |

**Kept for now:** the Matrix Admin theme, the legacy six result tables, and the
legacy HTML pages. They are replaced in Phase 2 (compatibility views) and
Phase 3 (HTMX shell), not in 2.1.

## Consequences

- The dependency set is Python 3.12-only; 2.0.x remains the last 3.10/3.11
  compatible line.
- `django-notifications-hq` has no PyPI release for the pinned commit, so
  `pip-audit` skips it. This is an accepted residual risk until the fork
  publishes 1.9.0 or we vendor it.
- Any new dependency must be compatible with Django 5.2, Python 3.12, and the
  locked container build.
