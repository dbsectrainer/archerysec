# Tenant-isolation test matrix

Every row below is exercised by `tests/test_tenant_isolation.py` with two
organizations and an administrator in each. "Covered" means a foreign-tenant
read/delete is asserted not to leak; "gap" is tracked for a later pass.

| Endpoint group | Read | Write/delete | Notes |
| --- | --- | --- | --- |
| Web scan list/vuln list/vuln info/details | ✅ | ✅ | #676 regression; foreign scan id returns 404 |
| Web scan delete | — | ✅ | Foreign scan remains |
| Network vuln info/details | ✅ | ✅ | Marking a foreign finding is refused |
| Network scan delete | — | ✅ | Foreign scan remains |
| Static vuln list/info/details | ✅ | ✅ | Scan delete covered |
| Cloud vuln list/info, scan delete | ✅ | ✅ | Foreign scan remains |
| Pentest list/details/edit | ✅ | ✅ | Foreign edit does not change the row |
| Inspec list/data, scan delete | ✅ | ✅ | Foreign scan remains |
| Dockle list/data, scan delete | ✅ | ✅ | Foreign scan remains |
| SSLScan/Nikto/Nmap results | ✅ | ✅ | Nikto/SSLScan delete covered |
| Scanner settings APIs (ZAP/Burp/OpenVAS) | ✅ | — | Foreign secrets not returned |
| User list | ✅ | ✅ | Edit/delete filter by organization |
| Project list | ✅ | ✅ | Project edit filter by organization |
| Aggregate scans API (`/api/v1/all-scans/`) | ✅ | — | No foreign findings |
| API v2 assets/scans/findings/import jobs | ✅ | ✅ | Foreign detail returns 404; bulk/update scoped |
| API v2 audit events/webhooks | ✅ | ✅ | Foreign objects invisible |
| Notifications | ✅ | — | Recipient-scoped, not organization-scoped |
| Settings writes (ZAP/Burp/Jira/OpenVAS) | — | 🟡 gap | Querysets are organization-filtered; add explicit two-org write tests |
| Exports (CSV/JSON/YAML) | — | 🟡 gap | Querysets are organization-filtered; add a foreign-export regression |
| Dashboard aggregates | — | 🟡 gap | Dashboard queries are being inventoried in the next pass |

## Reproduce

```bash
DJANGO_SETTINGS_MODULE=archerysecurity.settings.test \
  uv run python manage.py test tests.test_tenant_isolation
```

The suite is part of the full run (189 tests) and executes in CI on SQLite and
PostgreSQL 16.
