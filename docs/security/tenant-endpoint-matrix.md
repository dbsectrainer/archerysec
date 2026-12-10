# Tenant-isolation test matrix

Every row below is exercised by `tests/test_tenant_isolation.py` with two
organizations and an administrator in each. "Covered" means a foreign-tenant
read/delete is asserted not to leak; "gap" is tracked for a later pass.

| Endpoint group                             | Read | Write/delete | Notes                                                                                                                         |
| ------------------------------------------ | ---- | ------------ | ----------------------------------------------------------------------------------------------------------------------------- |
| Web scan list/vuln list/vuln info/details  | ✅   | ✅           | #676 regression; foreign scan id returns 404                                                                                  |
| Web scan delete                            | —    | ✅           | Foreign scan remains                                                                                                          |
| Network vuln info/details                  | ✅   | ✅           | Marking a foreign finding is refused                                                                                          |
| Network scan delete                        | —    | ✅           | Foreign scan remains                                                                                                          |
| Static vuln list/info/details              | ✅   | ✅           | Scan delete covered                                                                                                           |
| Cloud vuln list/info, scan delete          | ✅   | ✅           | Foreign scan remains                                                                                                          |
| Pentest list/details/edit                  | ✅   | ✅           | Foreign edit does not change the row                                                                                          |
| Inspec list/data, scan delete              | ✅   | ✅           | Foreign scan remains                                                                                                          |
| Dockle list/data, scan delete              | ✅   | ✅           | Foreign scan remains                                                                                                          |
| SSLScan/Nikto/Nmap results                 | ✅   | ✅           | Nikto/SSLScan delete covered                                                                                                  |
| Scanner settings APIs (ZAP/Burp/OpenVAS)   | ✅   | —            | Foreign secrets not returned                                                                                                  |
| User list                                  | ✅   | ✅           | Edit/delete filter by organization                                                                                            |
| Project list                               | ✅   | ✅           | Project edit filter by organization                                                                                           |
| Aggregate scans API (`/api/v1/all-scans/`) | ✅   | —            | No foreign findings                                                                                                           |
| API v2 assets/scans/findings/import jobs   | ✅   | ✅           | Foreign detail returns 404; bulk/update scoped                                                                                |
| API v2 audit events/webhooks               | ✅   | ✅           | Foreign objects invisible                                                                                                     |
| Notifications                              | ✅   | —            | Recipient-scoped, not organization-scoped                                                                                     |
| Self-service auth/recovery                 | ✅   | ✅           | User-scoped by design; enumeration, reset-link leakage, and invite email failures are tested; auth endpoints are rate-limited |
| Settings writes (ZAP/Burp/Jira/OpenVAS)    | —    | ✅           | Jira write tested; ZAP/Burp/OpenVAS writes are organization-filtered and covered by the settings-read isolation test          |
| User edit/delete                           | —    | ✅           | Foreign user name/password unchanged; delete no-op                                                                            |
| Project edit                               | —    | ✅           | Foreign project name unchanged                                                                                                |
| API key delete                             | —    | ✅           | Foreign key remains                                                                                                           |
| Report upload project                      | —    | ✅           | Foreign project id is rejected before parsing                                                                                 |
| Scan schedules                             | ✅   | ✅           | Schedule rows/beat entries are organization-scoped (`tests/test_scheduling.py`)                                               |
| API v2 import + engagement                 | —    | ✅           | Foreign engagement is rejected                                                                                                |
| Exports (CSV/JSON/YAML)                    | —    | ✅           | Compliance exports and dashboard project export reject foreign scans/projects                                                 |
| Dashboard aggregates                       | ✅   | ✅           | `trend_update` is organization-scoped and no longer iterates all projects                                                     |

## Reproduce

```bash
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test \
  uv run python manage.py test tests.test_tenant_isolation
```

The suite is part of the full run (205 tests) and executes in CI on SQLite and
PostgreSQL 16.
