# Governance

ArcherySec (this fork) is a community-maintained, self-hosted vulnerability
management platform licensed under GPL-3.0-only. This document says who
decides what. It follows the *Maintainer Council* shape from the
[CNCF governance templates](https://contribute.cncf.io/projects/best-practices/governance/templates/),
scaled to a very small project.

> **Honest status:** the project currently has **one maintainer**. Several rules
> below (second-maintainer review, independent security review) cannot be met
> yet; they are written as the target and flagged where they are not in force.
> See [docs/governance.md](docs/governance.md) for the asset inventory.

## Roles

| Role                | What they do                                                         |
| ------------------- | -------------------------------------------------------------------- |
| Contributor         | Anyone who opens an issue, PR, review or doc fix.                    |
| Maintainer          | Merges PRs, cuts releases, triages, owns the roadmap. Listed in [MAINTAINERS](MAINTAINERS). |
| Security reviewer   | Reviews security-relevant design and PRs. Must not be the author of the change under review. |
| Emeritus            | Former maintainer; keeps credit, loses merge rights.                 |

## Decisions

- **Everyday changes:** lazy consensus. A PR with one maintainer approval and
  green CI merges. A maintainer may not be the only approver of their own PR
  **once there are two maintainers**; until then self-merge is allowed only for
  documentation and test-only changes, and security-relevant code needs the
  independent reviewer when one exists.
- **Roadmap, gate, non-goal, supported-scanner or license changes:** a roadmap PR
  with a one-paragraph rationale (see ROADMAP §16), open for comment **at least
  7 days**, merged only with a maintainer approval.
- **Security reports:** handled privately per [SECURITY.md](SECURITY.md); never
  discussed in public issues until a fix ships.
- **Disputes:** discuss in the PR/issue; if unresolved after 14 days the
  maintainers vote (simple majority, tie → status quo). With one maintainer,
  the maintainer decides and records the reasoning in an ADR under `docs/adr/`.

## Becoming a maintainer

Sustained, high-quality contributions over at least 3 months, nominated by a
maintainer, with no objection from other maintainers within 7 days. Maintainers
commit to the time stated in the
[commitment template](docs/roadmap/maintainer-commitment-template.md).

## Inactivity and continuity (bus factor)

- A maintainer inactive for **6 months** moves to emeritus (reversible on
  request).
- `MAINTAINERS` must always name a **backup administrator** with repository
  admin rights.
- If the sole maintainer is unreachable for **90 days**, the backup
  administrator may (a) publish a final security-only release, then (b) either
  transfer stewardship or archive the repository with a migration note, as in
  the roadmap's fallback (ROADMAP §14). The roadmap rule stands: with fewer
  than two maintainers and one reviewer committed for six months, 3.0 work does
  not start.

## Contribution terms

Contributions are accepted under the project license (GPL-3.0-only). Whether to
require a Developer Certificate of Origin sign-off is an open decision:
[ADR 0007](docs/adr/0007-contribution-terms.md).

## Changes to this document

By pull request, following the roadmap-change rules above.
