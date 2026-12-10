# Security policy

## Supported versions

| Version | Supported                                                                           |
| ------- | ----------------------------------------------------------------------------------- |
| 2.1.x   | ✅ Security fixes (after 2.1.0 is tagged; until then, build from `master`)          |
| ≤ 2.0.6 | ❌ Unsupported: upstream releases include the #676 cross-tenant IDOR and weak defaults |

The upstream project is no longer maintained; this repository is the supported
line. There is no 2.0.x security branch.

## Reporting a vulnerability

**Please do not open a public GitHub issue for a security vulnerability.**

Use **GitHub private vulnerability reporting**:
[report a vulnerability](https://github.com/dbsectrainer/archerysec/security/advisories/new)
(repository **Security** tab → **Report a vulnerability**). The report is
visible only to the maintainers.

The `archerysec.com` mailboxes belonged to the upstream project and are not
monitored by this fork; do not use them. If you cannot use GitHub, open a
minimal public issue that says only "I have a security report; please enable a
private channel" and **no details**.

Include:

- affected version/commit and deployment model;
- a clear description and impact (especially tenant boundary impact);
- reproduction steps or a proof of concept;
- whether the issue is already public;
- a safe way to contact you.

## What to expect

| Stage                                      | Target                                                          |
| ------------------------------------------ | --------------------------------------------------------------- |
| Acknowledgement                            | Within 3 business days                                          |
| Triage and severity                        | Within 7 business days                                          |
| Fix or mitigation for critical/high issues | As fast as is practical; advisory coordinated with the reporter |
| Public advisory                            | Within 7 days of a released fix                                 |

We will credit reporters unless they ask to remain anonymous. There is no bug
bounty at this time.

## Scope

In scope: authentication and authorization, cross-organization isolation,
secret handling, upload processing, command injection, SSRF in scanner
targets, dependency vulnerabilities in supported versions, and container
hardening.

Out of scope: findings that require a compromised administrator account,
unsupported versions, scanner false positives, social engineering, denial of
service by an authenticated administrator, and vulnerabilities in third-party
scanner binaries themselves (report those upstream).

## Disclosure policy

1. Acknowledge and validate privately.
2. Audit for the same class of issue elsewhere.
3. Prepare a fix and tests, including a tenant-isolation regression where
   relevant.
4. Release the fix and publish a GitHub security advisory (with a CVE requested
   through GitHub, which is a CNA), then credit the reporter.
5. Publish an upgrade note. Fixes ship in the current and previous minor
   releases; see [docs/releases/process.md](docs/releases/process.md).

## Hardening checklist for operators

- Generate a unique `DJANGO_SECRET_KEY`; never use the historical default.
- Set an explicit `DJANGO_ALLOWED_HOSTS` and `DJANGO_CORS_ALLOWED_ORIGINS`.
- Terminate TLS and set `DJANGO_SECURE_SSL_REDIRECT=1`.
- Keep PostgreSQL and Redis off the public network.
- Restrict scanner credentials to the minimum required privileges.
- Back up the database before upgrades and keep the secrets key separate.
- Run `pip-audit` and the test suite in your own CI if you patch locally.
