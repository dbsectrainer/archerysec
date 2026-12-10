# API and developer documentation

The REST API uses HTTP methods and a RESTful endpoint structure. The OpenAPI 3
schema is the source of truth:

- Schema: `GET /api/schema/` (JSON) and `/api/schema/?format=openapi-json`
- Swagger UI: `/api/v1/docs/`
- Authentication: session, HTTP Basic, or JWT
  (`POST /api/v1/auth/login/`, refresh at `/api/v1/auth/refresh-token/`)
- API v2 is published under `/api/v2/`: assets, engagements, scans, findings,
  triage actions, imports, import jobs, saved filters, audit events, and
  webhooks.
- Import from the CLI:
  ```bash
  uv run python manage.py import_report --list-importers
  uv run python manage.py import_report --file report.sarif --importer sarif \
    --organization 1 --asset-identifier app.py --dry-run --json
  ```
- Conformance: `uv run python manage.py check_importers --json`.
- Backfill legacy findings: see
  [operations/legacy-backfill.md](operations/legacy-backfill.md).

The previous CoreAPI/`include_docs_urls` documentation was removed with DRF
3.16. The `archerysec-cli` project is maintained separately; verify its version
against the API schema before automating uploads.

For contribution workflow and local checks, see
[CONTRIBUTING.md](CONTRIBUTING.md).
