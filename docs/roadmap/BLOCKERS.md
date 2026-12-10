# Remaining blockers (Phases 0–2)

**As of:** 2026-12-10
**State:** seven roadmap checkboxes and the G0 staffing gate remain and each
requires a human action or repository release permission. Separately, a short
list of engineering gaps is still open (see EXECUTION-STATUS).

| ID  | Blocked item                                         | Why it cannot be completed here                                                                                                                                                               | What is ready                                                                                                 | Unblock action                                                                      |
| --- | ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| B1  | Recruit 5 design partners; complete 3+ interviews    | Requires real external organizations and consent; not a code artifact                                                                                                                         | [Design-partner kit](../design-partners/README.md), screener, interview guide, tracker                        | Maintainer schedules and records interviews                                         |
| B2  | Five design-partner interviews completed             | Same as B1                                                                                                                                                                                    | Same                                                                                                          | Same                                                                                |
| B3  | Create GitHub Projects, labels, milestones           | Upstream `archerysec/archerysec` is **read-only** for this account; the writable fork `dbsectrainer/archerysec` has **issues disabled**; creating metadata on a fork does not govern upstream | [Labels/milestones definitions](labels-and-milestones.md), [issue triage](issue-triage.md)                    | Upstream admin creates labels, milestones, and the project, then applies the triage |
| B4  | Publish 2.0.7 with a security advisory               | Publishing a release/tag/advisory needs maintainer release rights and a 2.0.x patch branch; the current branch contains 2.1 + 3.0-beta work                                                   | [2.0.7 advisory draft](../releases/2.0.7-advisory.md), changelog, fix + regression tests                      | Maintainer cuts the 2.0.7 branch, runs CI, publishes the release and advisory       |
| B5  | Five design partners using 3.0-beta                  | Follows from B1/B4 and a released beta                                                                                                                                                        | Migration guide, API v2, importer SDK, canonical model                                                        | Release 3.0-beta, onboard partners                                                  |
| B6  | Scanner-runner security design reviewed and approved | Requires a named human security reviewer and platform owner sign-off                                                                                                                          | [Design draft](../security/scanner-runner-design.md) with threat model, options, controls, approval checklist | Reviewer records approval and signs off the checklist                               |
| B7  | 3.0-beta is released with a migration guide          | Requires release rights and the G0/G1 gates above                                                                                                                                             | [3.0-beta migration guide](../releases/3.0-beta-migration.md), release checklist                              | Maintainer releases after gates pass                                                |
| G0  | Two maintainers + one security reviewer committed    | Organizational commitment; cannot be manufactured                                                                                                                                             | Governance roster template, recommendation                                                                    | Named people commit for six months                                                  |

## Status of the unblocked work

- 276 tests pass on SQLite, including with outbound HTTP blocked; ruff,
  migration-drift and `check --deploy` checks are clean. PostgreSQL 16 runs in
  CI and was not re-run in the latest review.
- Docker image builds and serves `/api/v1/`; Compose stack (web/worker/beat/
  PostgreSQL/Redis) reaches healthy and imports a finding (measured earlier;
  not re-measured after the review changes).
- Importer conformance is 21/21 on a shallow check plus 10 real-world reports.
- **Not everything engineering-side is finished.** A follow-up review found and
  fixed cross-tenant and API-key gaps, but a list of engineering gaps remains:
  see [Known gaps](EXECUTION-STATUS.md#known-gaps-not-closed).
- Details: [EXECUTION-STATUS.md](EXECUTION-STATUS.md),
  [baseline report](../reports/2026-12-10-baseline.md).

## Decision

The roadmap's Phase 0–2 gates and release criteria are not met. The items in
the table above are blocked on human/release actions; the engineering gaps in
EXECUTION-STATUS are not blocked and can proceed in parallel. Nothing should be
tagged or advertised as 2.0.7, 2.1 or 3.0-beta until the cross-tenant fixes in
this branch are on the release branch.
