# Labels, milestones, and project fields

## Labels

| Label              | Use                                                      |
| ------------------ | -------------------------------------------------------- |
| `area:security`    | Authentication, authorization, tenancy, secrets, uploads |
| `area:platform`    | Django, dependencies, Celery, database                   |
| `area:data`        | Schema, migration, findings model                        |
| `area:imports`     | Parsers and SARIF                                        |
| `area:scanning`    | Orchestration and scanner containers                     |
| `area:api`         | REST API, OpenAPI, webhooks                              |
| `area:ux`          | Templates, HTMX, accessibility                           |
| `area:ops`         | CI, Docker, Helm, observability                          |
| `area:community`   | Docs, governance, contributor experience                 |
| `priority:P0`      | Security or release blocker                              |
| `priority:P1`      | Required for the current milestone                       |
| `priority:P2`      | Planned, not urgent                                      |
| `priority:P3`      | Backlog / unsupported                                    |
| `good first issue` | Scoped, tested, documented contribution                  |
| `needs-triage`     | Awaiting a maintainer decision                           |

## Milestones

| Milestone | Version  | Exit criteria                                                                                              |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------- |
| 2.0.7     | 2.0.7    | #676 fixed, secure defaults, PR CI, dependency baseline                                                    |
| 2.1       | 2.1      | Clean install < 10 min, zero critical/high dependency vulns, cross-tenant suite green, release + advisory  |
| 2.2       | 2.2      | SSRF guard, audit-log foundation, Helm skeleton, small bug fixes                                           |
| 3.0-beta  | 3.0-beta | Unified findings model, SARIF-first importer SDK, API v2, 20 importers > 99% fixtures, idempotent reimport |
| 3.0 GA    | 3.0 GA   | Multi-tenant operations, SSO/RBAC, orchestration, reporting, HTMX shell                                    |
| 3.1+      | 3.1+     | HA, integrations, community engine, ASPM groundwork                                                        |
| backlog   | —        | Not planned or needs evidence                                                                              |

## GitHub Projects fields

- **Status:** Backlog, Ready, In progress, In review, Done, Blocked.
- **Phase:** 0, 2.0.7, 1, 2, 3, 4.
- **Area:** one of the `area:*` labels.
- **Priority:** P0–P3.
- **Size:** S/M/L/XL.
- **Gate:** G0–G4 when the item is gate evidence.

## Applying the triage

The 2026-12-10 triage in [issue-triage.md](issue-triage.md) has not been
applied because it requires repository write access. A maintainer should:

1. Create the labels and milestones above.
2. Apply the proposed labels and milestone from the triage table.
3. Close or consolidate the duplicate OpenVAS and importer items.
4. Star the G0 evidence issues and link them from the roadmap.
