# G0/G1 recommendation (draft for maintainer sign-off)

**Date:** 2026-12-10
**Author:** Engineering workstream
**Status:** Draft recommendation — requires maintainer and security-reviewer
sign-off. This document records the evidence available from the repository; it
does not claim to replace the human gate.

## Decision requested

1. Ratify the strategy in [ROADMAP.md](../../ROADMAP.md) and the ADRs in
   [docs/adr](../adr/).
2. Confirm the committed plan as **2.0.7 + 2.1**, with 3.0 conditional on the
   G0/G1 gates.
3. Decide whether to proceed to a 3.0-beta build/release once the design-partner
   gate is met.

## Evidence summary

| Gate criterion               | Evidence                                                                           | Status             |
| ---------------------------- | ---------------------------------------------------------------------------------- | ------------------ |
| Reproducible suite           | 181 tests pass on SQLite and PostgreSQL 16; `uv.lock`; CI runs on PRs              | Pass               |
| Baseline report              | [2026-12-10-baseline.md](../reports/2026-12-10-baseline.md)                        | Pass               |
| Django 5.2 spike             | Suite green on Django 5.2.20 / Python 3.12 / DRF 3.18                              | Pass               |
| Tenant isolation pattern     | 34 two-organization tests; API v2 tenant tests; organization-scoped managers       | Pass               |
| Dependency risk              | `pip-audit` no known vulns; notifications fork not in advisory DB                  | Conditional        |
| Security defaults            | deploy check 0 issues; hashed/expiring API keys; encrypted credentials; SSRF guard | Pass               |
| Clean install                | Compose stack healthy in 24.5 s (prebuilt image); first import works               | Pass               |
| Data migration               | Idempotent backfill with dry run, per-source reconciliation, rollback guide        | Pass               |
| Importer quality             | 21/21 synthetic golden fixtures; real-world fixtures still needed                  | Conditional        |
| Design partners              | No interviews recorded                                                             | **Fail / blocked** |
| Maintainers + reviewer       | No signed commitments recorded                                                     | **Fail / blocked** |
| Scanner-runner design review | Draft written; no approval                                                         | **Fail / blocked** |

## Recommendation

**Proceed with the 2.0.7/2.1 security and platform release work.** The
technical evidence supports a trustworthy 2.1: the suite is reproducible,
tenant isolation is tested, defaults are hardened, credentials and API keys are
protected, the container stack is non-root and healthchecked, and the upgrade
path is documented.

**Do not publish 3.0-beta yet.** The repository contains a credible beta
foundation (canonical findings model, 21 importers, backfill, API v2), but the
roadmap gates require five design partners, committed maintainers/reviewer, and
an approved scanner-runner security design. Those are organizational actions
that cannot be satisfied by code. Shipping 3.0-beta without them would repeat
the project's history of announcing more than it can maintain.

If the human gates cannot be met, the fallback in the roadmap applies: ship
2.0.7/2.1 as a security and maintenance release and either transfer
stewardship or archive with a migration guide.

## Conditions before 3.0-beta release

- [ ] Two maintainers + one reviewer committed for six months.
- [ ] Five documented design-partner conversations; at least three confirm the
      MSSP/lean-team wedge.
- [ ] Real-world golden fixtures for the top importers replacing synthetic ones.
- [ ] Scanner-runner design reviewed and approved.
- [ ] Release owner, signing keys, and advisory process assigned.
- [ ] Compatibility plan for the legacy UI (canonical model read path) agreed.
