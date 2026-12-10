# Security policy

## Supported versions

| Version | Supported                                                                  |
| ------- | -------------------------------------------------------------------------- |
| 2.1.x   | ✅ Security fixes                                                          |
| 2.0.x   | ⚠️ Critical fixes only; upgrade to 2.1                                     |
| ≤ 2.0.6 | ❌ Unsupported (includes the #676 cross-tenant IDOR and insecure defaults) |

## Reporting a vulnerability

**Please do not open a public GitHub issue for a security vulnerability.**

Send a report to **security@archerysec.com** and **info@archerysec.com**.
If e-mail delivery fails, open a minimal public issue asking for a private
channel without disclosing the vulnerability.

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
4. Release the fix and advisory, then credit the reporter.
5. Publish an upgrade note; critical fixes may be backported to 2.0.x at the
   maintainers' discretion.

## Hardening checklist for operators

- Generate a unique `DJANGO_SECRET_KEY`; never use the historical default.
- Set an explicit `DJANGO_ALLOWED_HOSTS` and `DJANGO_CORS_ALLOWED_ORIGINS`.
- Terminate TLS and set `DJANGO_SECURE_SSL_REDIRECT=1`.
- Keep PostgreSQL and Redis off the public network.
- Restrict scanner credentials to the minimum required privileges.
- Back up the database before upgrades and keep the secrets key separate.
- Run `pip-audit` and the test suite in your own CI if you patch locally.
