# Supported versions

**Release line:** 2.1.x (current)
**Last updated:** 2026-12-10

| Component             | Supported                               | Notes                                                                    |
| --------------------- | --------------------------------------- | ------------------------------------------------------------------------ |
| Python                | **3.12**                                | 3.10/3.11 support ended with 2.0.x.                                      |
| Django                | **5.2 LTS**                             | Security support through April 2028.                                     |
| Django REST Framework | **3.16+**                               | OpenAPI 3 via drf-spectacular.                                           |
| PostgreSQL            | **16**                                  | Required for production; SQLite is for tests and local experiments only. |
| Redis                 | **7**                                   | Celery broker/result backend and Beat scheduling.                        |
| Docker / Compose      | Current Docker Engine + Compose v2      | The supported deployment path.                                           |
| Browsers              | Current Chrome, Firefox, Safari, Edge   | Legacy themes are expected to be replaced in Phase 3.                    |
| Operating system      | Linux containers; macOS for development | Windows-native is not a first-class deployment target.                   |

## Component lifecycle

| Version | Status                     | End of support                                       |
| ------- | -------------------------- | ---------------------------------------------------- |
| 2.1.x   | Current stable             | Until 2.2 is released and adoption is verified       |
| 2.0.x   | Security-only, end of line | No new features; upgrade to 2.1                      |
| ≤ 2.0.6 | Unsupported                | Known cross-tenant IDOR (#676) and insecure defaults |

## Scanner versions

Scanner compatibility is intentionally curated (see
[ADR 0003](adr/0003-supported-scanners.md)). Report **import** is supported for
any scanner whose report format is on the importer list. Do not assume the
latest upstream scanner release is supported by the built-in launcher; report
import is the stable fallback.

## Upgrade cadence

Security fixes may ship at any time. Feature releases target a four-week
cadence. Every release updates [CHANGELOG.md](../CHANGELOG.md) and links back
to the relevant roadmap section.
