# Governance inventory

**Last reviewed:** 2026-12-10
**Owner:** Maintainer / tech lead (a single maintainer; see [MAINTAINERS](../MAINTAINERS))

The upstream project (`archerysec/archerysec`) has had no commits since
2024-10 and is no longer maintained. **This fork is the project.** The inventory
therefore separates what this fork controls from what still belongs to the
upstream owners and must not be relied on or advertised as ours.

Facts marked *verified* were checked on 2026-12-10; **unverified** items need
account-level access or legal advice. Policy lives in
[GOVERNANCE.md](../GOVERNANCE.md).

## Assets this fork controls

| Asset                        | Detail                                                  | Status / action                                                                                           |
| ---------------------------- | ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Source repository            | `github.com/dbsectrainer/archerysec` (verified, public) | Enable 2FA, branch protection (required PR + CI), and private vulnerability reporting.                    |
| Container registry           | `ghcr.io/dbsectrainer/archerysec` (release workflow)    | No image published yet. First tag will create it; images are cosign-signed ([verify](releases/verify-images.md)). |
| Security advisories / CVEs   | GitHub repository advisories (GitHub is a CNA)          | Must be enabled on the fork; see [SECURITY.md](../SECURITY.md).                                           |
| Issues / Projects            | Issues are **disabled** on the fork                     | `scripts/github-bootstrap.sh --enable-issues` (opt-in) creates labels and milestones.                     |
| Actions secrets              | Only the built-in `GITHUB_TOKEN` is required            | No Docker Hub or PyPI credentials needed; `docker_hub_push.yml` is skipped on forks.                      |

## Assets that belong to the upstream owners (do not rely on them)

| Asset                    | Observation (verified)                                  | Consequence for this fork                                                                                 |
| ------------------------ | ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| GitHub org `archerysec`  | Exists; ownership unknown                               | We cannot publish there. Cross-links in docs should say "upstream".                                       |
| Docker Hub `archerysec/archerysec` | Active                                        | We cannot publish there; images ship from GHCR. Do not tell users to pull the Docker Hub image.           |
| PyPI `archerysec`        | 404 (no package); `archerysec-cli` 3.1.17 is a separate package | Do not assume the name is ours; verify before publishing anything.                              |
| Domain `archerysec.com`  | Resolves; registrar/owner unverified                    | `info@`/`security@` mailboxes are not monitored by this fork (issue #676 reported delivery failure).      |
| Social accounts, README sponsor links | `@archerysec`, `.github/FUNDING.yml` → upstream author's sponsors page | Decide whether to keep crediting upstream or replace; do not imply this fork receives those funds. |

## Brand and trademark

"ArcherySec" is the upstream project's name; no registration evidence was
found. GPL-3.0 licenses the **code**; it does not license the **name**. Open
decision, with consequences recorded in the
[human-input playbook](roadmap/human-input-playbook.md#6-governance-assets-trademark-domain-brand):

1. **Keep the name** with a visible "community-maintained fork of ArcherySec"
   notice, truthful references to upstream, and no claim of being the official
   project; or
2. **Rename** before the first public release, which is cheapest now (no
   published images or packages yet).

Obtain legal advice before relying on the name commercially.

## Maintainer commitments (G0)

The roadmap requires **two maintainers and one security reviewer** committed
for six months before Phase 2/3 work that needs them.

| Role                   | Name                                | Commitment | Evidence |
| ---------------------- | ----------------------------------- | ---------- | -------- |
| Maintainer / tech lead | repository owner (`@dbsectrainer`)  | _to be recorded_ ([template](roadmap/maintainer-commitment-template.md)) |          |
| Maintainer             | _to be named_                       | _pending_  |          |
| Security reviewer      | _to be named_ (independent of the author of the change under review) | _pending_ |   |

**Status:** not satisfied: one maintainer, no independent reviewer. Until it
is, the committed plan is **2.1** and 3.0 stays conditional. This is a human
decision, not a code change.

## Access and security checklist

Run these once, in order. Commands assume an authenticated `gh` with admin
rights; replace `OWNER/REPO` with `dbsectrainer/archerysec`.

- [ ] Enable 2FA on the GitHub account that owns the repository (account
      settings; cannot be scripted).
- [ ] Enable private vulnerability reporting:
      `scripts/github-bootstrap.sh --enable-private-reporting` or
      `gh api -X PUT repos/OWNER/REPO/private-vulnerability-reporting`.
- [ ] Enable branch protection on `master`: require a pull request, required
      status checks (`ci`), and no force-push. Settings → Branches, or
      `gh api -X PUT repos/OWNER/REPO/branches/master/protection` with a JSON body.
- [ ] Enable Dependabot alerts and security updates (Settings → Code security).
- [ ] Enable secret scanning and push protection (Settings → Code security).
- [ ] Decide the brand question above before the first release.
- [ ] Record in `MAINTAINERS` a **backup administrator** with repository admin
      rights, so the repository is recoverable if the owner is unavailable.
- [ ] Obtain legal advice on trademark and the GPL/commercial model.
