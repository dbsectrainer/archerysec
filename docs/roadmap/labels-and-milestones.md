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
| 2.1       | 2.1      | Clean install < 10 min, zero critical/high dependency vulns, cross-tenant suite green, release + advisory  |
| 2.2       | 2.2      | SSRF guard, audit-log foundation, Helm skeleton, small bug fixes                                           |
| 3.0-beta  | 3.0-beta | Unified findings model, SARIF-first importer SDK, API v2, 20 importers > 99% fixtures, idempotent reimport |
| 3.0 GA    | 3.0 GA   | Multi-tenant operations, SSO/RBAC, orchestration, reporting, HTMX shell                                    |
| 3.1+      | 3.1+     | HA, integrations, community engine, ASPM groundwork                                                        |
| backlog   | —        | Not planned or needs evidence                                                                              |

## GitHub Projects fields

- **Status:** Backlog, Ready, In progress, In review, Done, Blocked.
- **Phase:** 0, 1, 2, 3, 4. (2.0.7 was dropped; its fixes ship in 2.1.)
- **Area:** one of the `area:*` labels.
- **Priority:** P0–P3.
- **Size:** S/M/L/XL.
- **Gate:** G0–G4 when the item is gate evidence.

## Applying this to the fork

The upstream tracker is abandoned and the fork's issues are disabled. From a
machine with `gh` authenticated as the repository owner:

```bash
scripts/github-bootstrap.sh --dry-run                      # review the commands
scripts/github-bootstrap.sh --enable-issues --enable-private-reporting
```

The script is idempotent (labels use `--force`; milestones are created only if
missing) and takes `-R owner/repo` for another repository. It also adds the
`type:*`, `status:*`, `help wanted` and `stale` labels, which the table above
predates. GitHub Projects boards are created in the UI with the fields above.

[issue-triage.md](issue-triage.md) refers to **upstream** issue numbers. Those
numbers mean nothing in the fork's tracker; use the table as a backlog seed and
open fresh issues for the items you still want, rather than importing it.

## Triage policy (once issues are on)

- Every new issue gets `needs-triage`; a maintainer labels it (`type:*`,
  `area:*`, `priority:*`, milestone) within **7 days**.
- Waiting on the reporter: `status:needs-info`; close after 30 days of silence.
- Vulnerability reports never belong in public issues; the issue chooser sends
  them to private reporting.
- Stale handling is a maintainer decision; if automated, use a conservative
  window (e.g. mark `stale` at 60 days, close at 90) and exempt `priority:P0`/`P1`
  and `good first issue`.
