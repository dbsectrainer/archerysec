# ADR 0007: Contribution terms (DCO vs CLA vs none)

- **Status:** Proposed. The maintainer has not decided; nothing is enforced.
- **Date:** 2026-12-10

## Context

The code is GPL-3.0-only. It was written by the upstream project's contributors,
who keep their copyright; this fork adds its own changes on top. Consequences:

- **Relicensing (e.g. to AGPL or an open-core split) needs every copyright holder's
  consent**, including upstream contributors who may be unreachable. "-only"
  also means the license cannot be upgraded to a later GPL version by the project
  alone. A CLA signed *from now on* does not fix past contributions.
- Any commercial model (hosted service, support, open-core) must be designed
  around that, with legal advice.

## Options

| Option | Effect | Cost |
| ------ | ------ | ---- |
| **DCO** (`Signed-off-by` on each commit, checked in CI) | Contributors certify they may submit the work under the project license ("inbound = outbound"). No extra rights to the project. | Very low; `git commit -s`. Used by the Linux kernel; GitLab and OpenStack moved from a CLA to DCO. |
| **CLA** | Grants the project broader rights, which is what makes later relicensing possible. | Deters contributors, needs a signing flow and counsel. A CLA is a contract and gives broader rights than the open source license ([Linux Foundation](https://bestpractices.linuxfoundation.org/ip/contribution-mechanisms-cla.html), [CERN OSPO](https://ospo.docs.cern.ch/recommendations/CLAs-and-DCOs)). |
| **Neither** | Contributions are implicitly under GPL-3.0-only (inbound = outbound by the license itself), with no provenance record. | None, but no sign-off trail. |

The DCO does not by itself address patents unless the license grants them
(GPL-3.0 includes a patent grant for contributors).

## Recommendation (not a decision)

Adopt the **DCO**: it is cheap, keeps the license model simple, and does not
promise a relicensing path that the upstream contribution history makes
impractical. Revisit a CLA only if a concrete commercial model needs it **and**
counsel has reviewed the contributor audit below.

## Before deciding

1. Run `scripts/contributor-audit.sh` to inventory commit authors/organizations.
2. Run `scripts/license-audit.sh` to list third-party licenses (including the
   Git-pinned `django-notifications-hq`).
3. Ask counsel: can the project be relicensed at all, and is a hosted-service or
   open-core model compatible with GPL-3.0-only.

## If the DCO is chosen

Add `Signed-off-by` to `CONTRIBUTING.md`, enable the DCO GitHub App or a small CI
check, and document `git commit -s`. Existing commits are not retroactively signed.

## Decision record (fill in)

| Decision | Date | Decided by |
| -------- | ---- | ---------- |
|          |      |            |
