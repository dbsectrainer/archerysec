# Settings guide

Settings are per organization and require the **Admin** role. Navigate to
**Settings** (`/settings/settings/`).

## ZAP

1. Open **Settings → ZAP** (`/zapscanner/zap_setting/`).
2. Enter the ZAP host, port, and API key; enable the scanner.
3. Save. ArcherySec tests the connection and records the status.

Run ZAP in daemon mode on a trusted network only; see the
[ZAP documentation](https://www.zaproxy.org/docs/).

## Burp

1. Open **Settings → Burp** (`/burpscanner/burp_setting/`).
2. Enter the Burp REST endpoint and API key, then save.
3. The REST launcher is retained for compatibility but is demoted in Phase 3;
   report import is the long-term path.

## OpenVAS / Greenbone

1. Open **Settings → OpenVAS** (`/networkscanners/openvas_setting/`).
2. Enter the OMP host, port (default 9390), user, and password.
3. Save and test the connection.

2.1 supports the legacy OMP interface. A containerized Greenbone/GMP scanner
arrives in Phase 3; see [ADR 0003](adr/0003-supported-scanners.md).

## E-mail

Open **Settings → Email** and configure the SMTP host, port, TLS, user, and
password. These credentials are stored per organization and will be encrypted
at rest with the Phase 1 secrets work (ADR 0006).

## Jira

Open **Settings → Jira** and configure the server, project, username, and API
token. Jira credentials are organization-scoped and will be encrypted at rest.
