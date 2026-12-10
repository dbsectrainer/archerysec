# Human-input playbook

Everything the roadmap still needs **a person** for, what industry practice says
about it, what the repository now provides to make it quick, and the one thing
that only you can do. Owners and dates are blank on purpose: an unowned item
does not get done. Fill them in.

> **Context.** The upstream project is abandoned; this fork is the project.
> That removes some blockers (nobody else to ask for admin rights, no 2.0.x line
> to patch) and adds others (the name, domain, Docker Hub and PyPI belong to the
> upstream owners; there is one maintainer). Research notes marked *(unverified)*
> come from secondary sources or gaps in the search; check the primary source
> before relying on them.

| # | Item | Prepared in the repo | Only a person can | Owner | Due |
| - | ---- | -------------------- | ----------------- | ----- | --- |
| 1 | Design-partner interviews (B1/B2/B5) | [kit + templates](../design-partners/README.md) | Recruit, interview, record evidence | | |
| 2 | Labels, milestones, issues (B3) | [`scripts/github-bootstrap.sh`](../../scripts/github-bootstrap.sh), [issue forms](../../.github/ISSUE_TEMPLATE/) | Run the script; enable issues | | |
| 3 | Advisories + first release (B4/B7) | [advisories](../releases/2.1.0-advisory.md), [process](../releases/process.md), [verify](../releases/verify-images.md), hardened [release workflow](../../.github/workflows/release.yml) | Tag, publish advisories, request CVEs | | |
| 4 | Scanner-runner review (B6) | [design](../security/scanner-runner-design.md), [reference manifests](../security/runner-reference/) | An independent reviewer signs | | |
| 5 | Maintainers, reviewer, sign-off (G0) | [GOVERNANCE.md](../../GOVERNANCE.md), [MAINTAINERS](../../MAINTAINERS), [commitment template](maintainer-commitment-template.md), [sign-off block](g0-g1-recommendation.md#sign-off) | People commit and sign | | |
| 6 | Brand, trademark, domain | [governance inventory](../governance.md) | Decide keep-vs-rename; legal advice | | |
| 7 | License and contribution terms | [ADR 0007](../adr/0007-contribution-terms.md), `scripts/contributor-audit.sh`, `scripts/license-audit.sh` | Decide; counsel for anything beyond DCO | | |
| 8 | Signed images | Pinned images/actions, scan gate, in-CI verification (done) | Push the first tag; confirm the first signed image verifies | | |

## 1. Design partners

**Practice.** Customer-discovery interviews follow the *Mom Test* approach: ask
about specific past behaviour, not hypothetical opinions, and treat commitments
(time, a trial, a budget line) as the signal rather than compliments
([book report](https://mtlynch.io/book-reports/the-mom-test/)). The book gives no
fixed count; secondary sources suggest 3–5 for early direction, patterns
repeating around ten, and "stop when new interviews stop teaching you anything"
([echai](https://echai.ventures/startingup/customer-research/how-many-customer-interviews-do-i-need-before-i-trust-the-signal)),
which are blog-grade rules of thumb. Vendor buyer's guides for MSSPs stress true
multi-tenant separation, RBAC across clients, white-label reporting, SLA/KPI
dashboards, SOC 2/GDPR expectations, and asking vendors about audit-log retention
and data residency
([Security Boulevard checklist](https://securityboulevard.com/2026/12/msp-buyers-checklist-12-must-haves-in-a-vulnerability-management-platform-cavelo/)).
Treat these as hypotheses to test in interviews, not facts.

**Repo.** The kit already had a screener, a 12-question guide and pass thresholds.
Added: consent and data handling, outreach channels, synthesis, beta terms, a
diversity rule and a testable definition of "active partner".

**Your step.** Book five interviews. Five is a floor for a go/no-go, not proof of
demand. Do not record an interview that did not happen.

## 2. GitHub setup

**Practice.** Milestones and labels classify work; Projects can show a roadmap
layout with a target-date field and mark blocking relationships
([GitHub](https://docs.github.com/en/issues/planning-and-tracking-with-projects/learning-about-projects/best-practices-for-projects)).
Stale-issue and good-first-issue guidance was not found *(unverified)*; the triage
policy in [labels-and-milestones.md](labels-and-milestones.md) is a conservative
default, not a standard.

**Your step.** `scripts/github-bootstrap.sh --dry-run`, review, then run it with
`--enable-issues --enable-private-reporting`. Create the Projects board in the UI.

## 3. Security advisories and the first release

**Practice.** Use GitHub repository security advisories: draft privately, fix in
the advisory's private fork if needed, publish after the patched release exists;
GitHub is a CNA, normally reviews CVE requests within about 72 hours, and a
published advisory feeds the GitHub Advisory Database and Dependabot alerts
([coordinated disclosure](https://docs.github.com/en/code-security/concepts/vulnerability-reporting-and-management/coordinated-disclosure),
[publishing](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/publishing-a-repository-security-advisory)).
The [OpenSSF guide](https://oss-vulnerability-guide.openssf.org/) supplies
SECURITY.md, embargo and runbook templates. One vulnerability per advisory so each
can get its own CVE. The exact advisory field list was not retrieved from a
primary source *(unverified)*.

**Repo.** Five advisories drafted with CVSS 3.1 vectors computed from the spec
formulas; the `scope` judgement is flagged for you. `SECURITY.md` now points to
private reporting instead of dead upstream mailboxes. 2.0.7 is dropped.

**Your step.** Enable private reporting, tag 2.1.0, publish the advisories with
real dates in the timeline, request CVEs.

## 4. Scanner-runner security review

**Practice.** Untrusted workloads need a boundary stronger than a plain
container; gVisor is a userspace kernel that keeps untrusted code off the host
kernel, used with a separate node pool and resource limits
([GKE Sandbox](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods)).
The Pod Security Standards *restricted* profile requires non-root and an explicit
seccomp profile ([PSS](https://kubernetes.io/docs/concepts/security/pod-security-standards/)).
Default-deny egress also blocks DNS, so allow it explicitly, and one common
pattern allows a CIDR except the metadata address; check that your CNI supports
`ipBlock.except` ([NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies),
[example](https://docs.vmware.com/en/VMware-Tanzu-Kubernetes-Grid-Integrated-Edition/1.19/tkgi/GUID-secure-metadata.html),
[guide](https://coralogix.com/guides/kubernetes-network-policy-guide/)).
`automountServiceAccountToken: false` for jobs is standard hardening but was not
confirmed by this research *(unverified)*.

**Repo.** Design split into *design approval* (before code) and *pre-GA
verification* (before production); STRIDE table; both profiles (Kubernetes and
rootless single-host, the latter restricted to trusted single-tenant use);
reference manifests (YAML-parsed only; not applied to a cluster); image
allowlist rule; draft attestation text; proposed answers to the four open
questions; a blank review record.

**Your step.** Find a reviewer who did not write the design and have them fill in
the review record. A friend who agrees with you is not independent.

## 5. Maintainers, reviewer, sign-off

**Practice.** The CNCF templates describe a *Maintainer Council* (suited to fewer
than ~12 maintainers), a separate maintainers file and contributor ladder, an
emeritus role so absent maintainers do not block decisions, and a continuity plan
([templates](https://contribute.cncf.io/projects/best-practices/governance/templates/),
[transitions](https://contribute.cncf.io/projects/best-practices/governance/governance-transitions)).
The OpenSSF Best Practices Badge (passing/silver/gold) is the usual external
yardstick and feeds the Scorecard check
([criteria](https://www.bestpractices.dev/criteria), [Scorecard](https://github.com/ossf/scorecard));
its governance criteria were not retrieved *(unverified)*.

**Repo.** `GOVERNANCE.md`, `MAINTAINERS`, `CODEOWNERS`, a commitment template, a
dated sign-off table, a continuity rule (90 days unreachable → final security
release, then transfer or archive).

**Your step.** Decide honestly. **With one maintainer the roadmap's own rule
applies**: if two maintainers and one reviewer cannot be committed for six
months, do not start Phase 3 and treat 3.0 as unfunded. Recording that choice in
the sign-off table is a legitimate outcome.

## 6. Brand, trademark, domain

**Practice.** Keep the trademark separate from the code; a foundation holding the
mark is the standard neutral arrangement; a fiscal host can manage money without
owning the name; failing to control how a mark is used ("naked licensing") can
forfeit it; US marks belong to the first user and only the owner can register
([Linux Foundation](https://www.linuxfoundation.org/blog/2020/07/open-source-communities-and-trademarks-a-reprise/),
[Google casebook](https://opensource.google.com/docs/casebook/trademarks)).
OWASP/SFC-specific policies were not retrieved *(unverified)*.

**Repo.** An inventory split into assets the fork controls and assets that belong
to upstream (Docker Hub, domain, PyPI names, social accounts, org). The
[governance inventory](../governance.md) states the keep-vs-rename options.

**Your step.** Decide **before the first public release**, when renaming is
cheapest. Keeping the name needs a clear "community fork" notice and legal advice.
Also note `.github/FUNDING.yml` still points at the upstream author's sponsors
page; decide whether to keep crediting it.

## 7. License and contribution terms

**Practice.** A CLA is a contract granting the project broader rights than the
open source license, which is what makes later relicensing possible (MongoDB
used this in 2019) but deters contributors; the DCO is a per-commit sign-off that
keeps inbound = outbound; GitLab and OpenStack moved from CLA to DCO
([CERN OSPO](https://ospo.docs.cern.ch/recommendations/CLAs-and-DCOs),
[Linux Foundation](https://bestpractices.linuxfoundation.org/ip/contribution-mechanisms-cla.html)).
GPL/AGPL network-use and open-core mechanics were not retrieved *(unverified)*:
counsel needed.

**Audits run for you (2026-12-10).**

- **Contributors:** 1,375 non-merge commits, 33 distinct author identities. About
  1,090 commits come from one upstream author's three name variants, plus
  roughly 120 bot commits; about 20 other humans contributed, and 12 authors made
  a single commit (hardest to re-contact). Consequence: relicensing is *conceivable*
  but needs those people's consent, and the license is GPL-3.0-**only**, so it
  cannot be moved to a later GPL by the project alone.
- **Dependencies:** `python-nmap` is GPL-3.0 (compatible). **`openvas_lib` declares
  a GPLv2 classifier but a `BSD3` license field**: contradictory metadata, and
  GPL-2.0-only code is not combinable with GPL-3.0-only. It is already slated for
  removal (Phase 3, Greenbone/GMP); verify its real license before any release.
  `django-notifications-hq` is MIT/BSD.

**Recommendation (not a decision).** Adopt the DCO if you want a sign-off trail;
leave relicensing and open-core to counsel. [ADR 0007](../adr/0007-contribution-terms.md)
records the options; nothing is enforced yet.

## 8. Signed, pinned images

**Practice.** Keyless Cosign signs the immutable **digest** using the workflow's
OIDC identity, so there is no key to store; verify signature *and* identity/issuer;
generate provenance outside the build job for SLSA-style guarantees
([Chainguard](https://edu.chainguard.dev/open-source/sigstore/how-to-keyless-sign-a-container-with-sigstore),
[SLSA containers](https://slsa.dev/blog/2023/02/slsa-github-workflows-container-ga),
[Docker](https://docs.docker.com/learn/content/build-a-trusted-delivery-pipeline/)).
Pin base images as `tag@sha256:…`; Dependabot refreshes digests that are already
there but will not add the first one
([Digestabot/Frizbee](https://edu.chainguard.dev/chainguard/containers/how-to-use/digestabot_frizbee/)).
Scorecard's exact pinning scoring was not retrieved *(unverified)*.

**Done in this change.** All GitHub Actions pinned to commit SHAs (verified against
the remote tags); `python`, `postgres`, `redis`, `zaproxy` and `mailhog` images
pinned by multi-arch digest; Dependabot now also watches compose files; the
release workflow adds a Trivy gate (fails on fixable critical/high), a build
cache, and a `cosign verify` step constrained to this repository's release
workflow; the Docker Hub workflow is skipped on forks; consumer verification is
documented. The pinned `Dockerfile` was built locally (exit 0, non-root user).

**Your step.** Push the first `v*` tag, watch the release workflow, and run the
documented `cosign verify` yourself. Not yet covered: the unaudited Git
dependency `django-notifications-hq`, SLSA L3 builder isolation, branch/tag
protection (needs repository admin).

## Release cadence

See [process](../releases/process.md). **Your step:** pick the first release date
and name a release manager and backup. A cadence with no named person is a wish.
