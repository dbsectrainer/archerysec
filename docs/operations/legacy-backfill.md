# Legacy findings backfill

The canonical findings model (`findings` app) is populated by API v2 imports.
Existing installations keep their legacy result tables; use `backfill_findings`
to copy them into the canonical model without changing the old tables.

## Supported sources

`web`, `network`, `static`, `cloud`, `pentest`, `inspec`, `dockle`, `nikto`.

The mapping is deterministic:

| Canonical field  | Legacy source                                                                                                            |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Asset identifier | scan URL, IP, project name, cloud account, or report location                                                            |
| Fingerprint      | organization + asset + rule/vuln id + title + location (SHA-256)                                                         |
| Severity         | normalized to critical/high/medium/low/info/unknown                                                                      |
| Status           | `false_positive=Yes` → false positive; closed/fixed → fixed; risk accepted/duplicate/out of scope mapped; otherwise open |
| First/last seen  | legacy `date_time` (or migration time)                                                                                   |
| Scan             | `importer_name=legacy-backfill`, `external_id=<source>:<legacy scan id>`                                                 |

## Dry run first

```bash
uv run python manage.py backfill_findings \
  --organization 1 --dry-run
```

This writes nothing and reports, per source, how many findings would be
created versus updated. Limit a large migration:

```bash
uv run python manage.py backfill_findings --organization 1 \
  --source web --source network --limit 1000
```

## Run

```bash
uv run python manage.py backfill_findings --organization 1
```

Re-running is idempotent: the same legacy scan reuses its canonical `Scan`
(`external_id`), findings match by fingerprint, and occurrences match by the
deterministic occurrence fingerprint. Rows with no title are skipped and
counted.

## Reconcile

```bash
# Counts by source
uv run python manage.py shell -c "
from findings.models import Finding, ImportJob, Scan
print('findings', Finding.objects.count())
print('scans', Scan.objects.filter(importer_name='legacy-backfill').count())
"

# Spot-check one legacy row
uv run python manage.py shell -c "
from findings.models import Finding
f = Finding.objects.filter(title__icontains='SQL').first()
print(f.title, f.severity, f.status, f.asset.identifier)
"
```

The command prints per-source totals and a bounded error list. A nonzero
`errors` count means some rows could not be mapped; inspect the reported source
and row ids before treating the migration as complete.

## Rollback

The backfill only inserts canonical rows; it never mutates legacy tables.
Preview, then roll back, per organization (optionally per `--source`):

```bash
uv run python manage.py backfill_findings --organization 1 --rollback --dry-run
uv run python manage.py backfill_findings --organization 1 --rollback
```

Rollback removes the backfill scans and their occurrences, then removes the
findings that exist only because of the backfill. It deliberately **keeps**:

- findings that have since been triaged (status history, notes, an assignee, or
  a risk acceptance) — reported as `findings_kept_triaged`;
- findings also observed by a non-backfill scan, or not created by the
  backfill — reported as `findings_kept_shared`;
- assets that already existed. Assets created by the backfill are marked with
  `metadata.legacy_source` and removed only when nothing else uses them. Assets
  created by a backfill run made **before** this marker existed carry no marker
  and are left in place.

The command is idempotent. Always take a database backup first; a restore is
the only way to undo a rollback:

```bash
docker compose exec -T db pg_dump -Fc -U "$DB_USER" "$DB_NAME" > pre-backfill.dump
```

## Limitations

- Free-text titles are used as the fingerprint fallback; a scanner that changes
  capitalization/whitespace between runs may produce a new finding.
- The legacy tables have no stable external finding id for most scanners, so
  the canonical finding id is not a continuation of any legacy id.
- The old HTML pages continue to read the legacy tables in Phase 2; switching
  the UI to canonical findings is Phase 3 work.
