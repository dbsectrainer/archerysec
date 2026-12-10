# G0/G1 recommendation (draft for maintainer sign-off)

**Date:** 2026-12-10
**Author:** Engineering workstream
**Status:** Draft recommendation — requires maintainer and security-reviewer
sign-off. This document records the evidence available from the repository; it
does not claim to replace the human gate.

## Decision requested

1. Ratify the strategy in [ROADMAP.md](../../ROADMAP.md) and the ADRs in
   [docs/adr](../adr/).
2. Confirm the committed plan as **2.1** (2.0.7 was dropped: upstream is
   unmaintained and this fork ships the fixes in 2.1), with 3.0 conditional on
   the G0/G1 gates.
3. Decide whether to proceed to a 3.0-beta build/release once the design-partner
   gate is met.

## Evidence summary

| Gate criterion               | Evidence                                                                           | Status             |
| ---------------------------- | ---------------------------------------------------------------------------------- | ------------------ |
| Reproducible suite           | 276 tests pass on SQLite (PostgreSQL 16 in CI); `uv.lock`; CI runs on PRs              | Pass               |
| Baseline report              | [2026-12-10-baseline.md](../reports/2026-12-10-baseline.md)                        | Pass               |
| Django 5.2 spike             | Suite green on Django 5.2.20 / Python 3.12 / DRF 3.18                              | Pass               |
| Tenant isolation pattern     | two-organization tests across v1 and v2 (`tests/test_tenant_isolation*.py`, `findings/tests`); organization-scoped managers       | Pass               |
| Dependency risk              | `pip-audit` no known vulns; notifications fork not in advisory DB                  | Conditional        |
| Security defaults            | deploy check 0 issues; hashed/expiring API keys; encrypted credentials; SSRF guard | Pass               |
| Clean install                | Compose stack healthy in 24.5 s (prebuilt image); first import works               | Pass               |
| Data migration               | Idempotent backfill with dry run, per-source reconciliation, rollback guide        | Pass               |
| Importer quality             | 21/21 synthetic golden fixtures; real-world fixtures still needed                  | Conditional        |
| Design partners              | No interviews recorded                                                             | **Fail / blocked** |
| Maintainers + reviewer       | One maintainer (the fork owner); no second maintainer or independent reviewer; no signed commitments | **Fail / blocked** |
| Scanner-runner design review | Draft written; no approval                                                         | **Fail / blocked** |

## Recommendation

**Proceed with the 2.1 security and platform release work.** The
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
2.1 as a security and maintenance release and either transfer
stewardship or archive with a migration guide.

## Conditions before 3.0-beta release

- [ ] Two maintainers + one reviewer committed for six months.
- [ ] Five documented design-partner conversations; at least three confirm the
      MSSP/lean-team wedge.
- [ ] Real-world golden fixtures for the top importers replacing synthetic ones.
- [ ] Scanner-runner design reviewed and approved.
- [ ] Release owner, signing keys, and advisory process assigned.
- [ ] Compatibility plan for the legacy UI (canonical model read path) agreed.

## Sign-off

A gate is passed only when a person signs it. Replace each blank; do not sign
for someone else.

| Decision | Outcome (approved / rejected / deferred) | Name / handle | Date | Notes |
| -------- | ---------------------------------------- | ------------- | ---- | ----- |
| Ratify strategy (ROADMAP + ADRs) |  |  |  |  |
| Committed plan = 2.1; 3.0 conditional |  |  |  |  |
| Maintainer capacity (see [commitment template](maintainer-commitment-template.md)) |  |  |  |  |
| Independent security reviewer named |  |  |  |  |
| Proceed to 3.0-beta (only after the conditions above) |  |  |  |  |

**Single-maintainer rule.** The roadmap's decision rule applies as written: if
two maintainers and one reviewer cannot be committed for six months, switch to
the maintenance-only strategy rather than starting Phase 3. Recording that
choice here is a valid, honest outcome.
