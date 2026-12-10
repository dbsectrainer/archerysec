# ArcherySec Roadmap

> **Status:** Draft for maintainer sign-off
>
> **Last updated:** 2026-12-10 (v0.3: checkboxes reconciled with a code review)
>
> **Strategy:** Batteries-included, multi-tenant vulnerability orchestration and management
>
> **Planning horizon:** committed: 2.0.7 + 2.1 (10 weeks); conditional: 36 weeks to 3.0 GA
>
> **Next review:** Phase 0 exit gate
>
> **Execution status:** [docs/roadmap/EXECUTION-STATUS.md](docs/roadmap/EXECUTION-STATUS.md)

## Contents

- [1. Executive summary](#1-executive-summary)
- [2. Positioning](#2-positioning)
- [3. Current baseline](#3-current-baseline)
- [4. Guiding principles](#4-guiding-principles)
- [5. Strategy](#5-strategy)
- [6. Release themes and timeline](#6-release-themes-and-timeline)
- [7. Phase plans](#7-phase-plans)
- [8. Workstreams](#8-workstreams)
- [9. Target architecture](#9-target-architecture)
- [10. Effort and team](#10-effort-and-team)
- [11. KPIs](#11-kpis)
- [12. Risks and mitigations](#12-risks-and-mitigations)
- [13. Non-goals](#13-non-goals)
- [14. Decision gates](#14-decision-gates)
- [15. Immediate backlog](#15-immediate-backlog)
- [16. How this roadmap is maintained](#16-how-this-roadmap-is-maintained)
- [17. References](#17-references)
- [18. Assumptions and limitations](#18-assumptions-and-limitations)

---

## 1. Executive summary

> **Fork notice (2026-12-10).** The upstream project is no longer maintained and
> this repository is the continuing fork. Consequences: the **2.0.7 patch is
> dropped** (its fixes ship in 2.1.0); the Docker Hub, PyPI, domain and org
> assets belong to upstream and are not ours (see
> [governance](docs/governance.md)); and there is **one maintainer**, so gate G0
> is not met. Open human decisions are tracked in the
> [human-input playbook](docs/roadmap/human-input-playbook.md).

ArcherySec is a stalled but salvageable open-source vulnerability assessment and management platform. It has real assets: a working Django application, 30+ scanner parsers, built-in scan orchestration, a multi-organization data model, and 2,478 GitHub stars. It also has serious debt: the default branch has not changed since October 2024, the last release was v2.0.6 in May 2024, Django 4.2 is end-of-life, CI cannot run the project's supported Python version, scanner and API credentials are stored in plaintext, and a cross-tenant IDOR remains open.

This roadmap is deliberately **not** a feature-parity plan. DefectDojo has 200+ importers and enterprise breadth; Faraday has agent-based pentest orchestration and active AI investment. ArcherySec cannot win by copying either. It can win by being the **self-hosted, multi-tenant, batteries-included scanning and vulnerability management platform for MSSPs, consultancies, and lean product-security teams** — the only stack where one install runs scans, normalizes findings, supports multiple client organizations, and produces client-ready reports.

The plan is organized around four releases:

| Release      | Target  | Theme              | Outcome                                                                                        |
| ------------ | ------- | ------------------ | ---------------------------------------------------------------------------------------------- |
| **2.0.7**    | Week 3  | Stop the bleeding  | #676 fixed, secure default settings, CI running on PRs                                         |
| **2.1**      | Week 10 | Trustworthy        | Secure, supported, installable in under 10 minutes                                             |
| **3.0-beta** | Week 22 | One findings model | Unified asset/finding schema, SARIF-first imports, API v2                                      |
| **3.0 GA**   | Week 36 | The wedge          | Multi-tenant operations, SSO/RBAC, orchestration, risk prioritization, reporting, new UI shell |

**Committed vs conditional.** The project has one effective maintainer and no funding today, while 3.0 needs 2–3 FTE for 8–10 months. The **committed plan is 2.0.7 + 2.1**, which one or two people can deliver. **3.0 is conditional** on passing G0 and G1 with the staffing those gates require. Plan and communicate as if 3.0 may not happen.

If the Phase 1 or Phase 2 gates fail, the project should not pretend to compete. The fallback is a maintenance/security release and an honest hand-off or archive. That decision is defined in [Decision gates](#14-decision-gates).

## 2. Positioning

**One-line positioning:** _ArcherySec is the self-hosted, multi-tenant scanning and vulnerability management platform for teams that need results in an afternoon, not a six-week deployment._

### Primary audience

- **MSSPs and consultancies** managing multiple client organizations, needing tenant isolation, per-client branding, scheduled scan packs, and client-ready reports.
- **Lean product-security teams (2–20 people)** that want scanning, triage, and CI/CD gating in one stack without operating a separate scanner fleet.
- **Cost-sensitive, self-hosted buyers** who value GPL licensing, no per-agent fees, and data residency.

### Why ArcherySec can win

- **One stack, not two:** scanning and management in the same product. DefectDojo does not scan; Faraday is pentest-centric.
- **Multi-tenant by design:** organizations, projects, roles, and client reporting are already modeled — they must be enforced correctly.
- **Time-to-value:** a clean `docker compose up` with a first finding in under 10 minutes.
- **Closed-loop remediation:** scan → ticket → retest → auto-close, without leaving the platform.
- **Deployment flexibility:** Docker Compose, Helm, air-gapped/self-hosted, no mandatory SaaS.

### What this roadmap does not claim

- We are **not** claiming ASPM at launch. ASPM implies an asset graph, posture scoring, and broad integrations. We earn that label after the unified findings model and risk scoring are real.
- We are **not** trying to match DefectDojo's 200+ parsers. We support 20 importers well, starting with SARIF.
- We are **not** building autonomous pentesting or an agent mesh. That is a later, evidence-led decision.

## 3. Current baseline

Facts below are as of **2026-12-10** and are the baseline this roadmap is measured against.

| Area                | Baseline                                                                                                                                                                                                                                                            |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Repository activity | Last `master` commit `f5d2de7` on 2024-10-08. No default-branch commits since.                                                                                                                                                                                      |
| Releases            | Last release v2.0.6 on 2024-05-31. No release in ~19 months.                                                                                                                                                                                                        |
| Community           | 2,478 stars, 521 forks, 33 open issues, one effective maintainer.                                                                                                                                                                                                   |
| Runtime             | Django `=4.2.9` (EOL 2026-04-07), Python `^3.10`, PostgreSQL 12, Poetry 1.6.1, `django-background-tasks`.                                                                                                                                                           |
| Security            | Open cross-tenant IDOR ([#676](https://github.com/archerysec/archerysec/issues/676)); plaintext Jira/OpenVAS/Burp/ZAP secrets; plaintext API keys; `ALLOWED_HOSTS = ["*"]`; `SECRET_KEY` default; debug toolbar enabled in base settings; `CORS_ALLOW_ALL_ORIGINS`. |
| Tests and CI        | 72 test functions, several placeholder test files, tests download fixtures from GitHub. CI never runs on pull requests: the test workflow triggers only on pushes to branch `workflow`, with Python 3.6–3.8.                                                        |
| Architecture        | Six parallel result tables; no unified finding model; no indexes/unique constraints; parser globals; scanners shell out on the web host; `created_time = auto_now`.                                                                                                 |
| Documentation       | README says Python 3.9; `setup.sh` enforces 3.10–3.11; `docs/index.md` says Python 2.7, OpenVAS 8, ZAP 2.7.                                                                                                                                                         |

### What we keep

- The parser library (refactored into an importer SDK).
- Built-in ZAP, Burp, OpenVAS, Nmap, Nikto, and SSLScan workflows (curated, not all maintained forever).
- Projects, organizations, roles, Jira integration, CI/CD policies, and report upload.
- The brand, stars, and community history.

### What we replace or retire

- **Replace:** `django-background-tasks`, CoreAPI docs, debug toolbar in base, the legacy PDF stack, six parallel result tables, the Matrix Admin theme.
- **Retire or demote:** Arachni, legacy OpenVAS Manager (OMP, port 9390), Burp REST launcher, Selenium-based authenticated scanning. These are high-maintenance, version-coupled, or abandoned; support them through report import instead.
- **Keep network vulnerability scanning:** MSSPs depend on it, and nuclei/Nmap do not replace it. The legacy OpenVAS Manager integration is replaced by a containerized Greenbone scanner driven over GMP (Phase 3), not dropped.

---

## 4. Guiding principles

1. **Security before features.** A vulnerability manager with a cross-tenant leak is not shippable. Tenant isolation, secrets, and authorization come before any new scanner.
2. **One findings model.** Every scanner writes to the same asset/finding/occurrence schema. No new per-scanner result table.
3. **Twenty importers, done well.** SARIF first, then the tools our users actually run. Quality and fixtures beat parser count.
4. **Strangler, not rewrite.** Keep the working Django core, replace components behind stable interfaces, and migrate data with dry runs and rollback.
5. **Multi-tenant by construction.** Every queryset, API key, background job, and report is organization-scoped by default, with tests that prove it.
6. **Boring operations.** Reproducible builds, lockfiles, SBOMs, healthchecks, backups, and an upgrade path. No `makemigrations` at boot.
7. **Community-friendly parsers.** A new importer should be a small, testable PR with checked-in fixtures — not a 500-line function with globals.
8. **Evidence over opinion.** Design partners, import success rates, and gate criteria decide the roadmap, not competitor feature lists.
9. **No parity theater.** We will not claim ASPM, 200+ integrations, or autonomous pentesting before the product supports them.
10. **Ship every four weeks.** A predictable cadence is a feature. A 19-month release gap is how the project stalled.

---

## 5. Strategy

Five strategies were considered. This roadmap commits to **A**, with **D** as an optional Phase 3 differentiator.

| Option                                 | Description                                                                                   | Verdict                                                          |
| -------------------------------------- | --------------------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| **A. Batteries-included multi-tenant** | Modernize scanning + management; win MSSPs and lean teams on time-to-value and tenant safety. | **Adopt.** Highest leverage from existing assets.                |
| B. Management-first vs DefectDojo      | Drop scanner launchers; compete on imports, lifecycle, SSO.                                   | Reject. Matching 200+ parsers is expensive and undifferentiated. |
| C. Pentest-first vs Faraday            | Build collaboration, agents, workspaces.                                                      | Reject for now. Faraday is strong, active, and AI-funded.        |
| D. AI-triage differentiator            | Dedupe clustering, severity normalization, remediation suggestions.                           | Adopt as an optional Phase 3 feature, not a standalone strategy. |
| E. Maintenance-only                    | Security/LTS release, then archive or hand off.                                               | Fallback if the decision gates fail.                             |

**Decision rule:** If the project cannot commit at least two maintainers and one reviewer for six months, switch to **E**. A relaunch without maintainer capacity is worse than an honest sunset.

---

## 6. Release themes and timeline

Weeks are relative to the kickoff date, not calendar dates. Calendar dates should be set at the Phase 0 exit gate.

| Phase | Version      | Weeks | Theme                           | Key outcome                                                                                 |
| ----- | ------------ | ----- | ------------------------------- | ------------------------------------------------------------------------------------------- |
| 0     | —            | 1–2   | Baseline and decision           | Reproducible baseline, triaged backlog, signed-off strategy, wedge validated                |
| 0     | **2.0.7**    | 1–3   | Security patch (parallel track) | #676 fixed, secure default settings, CI on PRs                                              |
| 1     | **2.1**      | 3–10  | Trustworthy                     | Django 5.2 LTS, Celery, tenant isolation, encrypted secrets, hashed API keys, clean install |
| 2     | **3.0-beta** | 11–22 | One findings model              | Unified schema, SARIF-first importer SDK, API v2; 2.2 maintenance release                   |
| 3     | **3.0 GA**   | 23–36 | The wedge                       | Multi-tenant operations, SSO/RBAC, orchestration, risk prioritization, reporting, UI shell  |
| 4     | **3.1+**     | 37+   | Scale and community             | HA, integrations, community engine, ASPM groundwork                                         |

### Delivery assumptions

- 2.0.7 and 2.1 assume 1–2 engineers. Phases 2–3 assume 2 senior full-stack engineers plus part-time DevOps/security support, and may add one frontend engineer. Without that staffing, 3.0 does not start.
- No major data-migration surprises. The Phase 1 spike produces a ±30% estimate before Phase 2 is authorized.
- Design partners are available for interviews and beta testing.
- Security fixes take priority over feature scope in every phase.

---

## 7. Phase plans

### Phase 0: Baseline and decision (Weeks 1–2)

**Goal:** Replace assumptions with evidence and make an explicit go/no-go decision.

**Deliverables**

- [x] Reproducible development environment (Python 3.12 required; 3.11 is no longer supported), lockfile, `.env.example`.
- [x] Run the full test suite and publish a baseline report: pass/fail/skip, duration, network-dependent and flaky tests. _(Measured on the modernized stack, not the original 2.0.6 environment; no skip or coverage figures.)_
- [x] Run `pip-audit`, `python manage.py check --deploy`, Docker build, and startup timing.
- [ ] Triage all 33 open issues: label security, close stale items, assign milestones. _(Proposal in `docs/roadmap/issue-triage.md`; not applied on GitHub, which needs upstream write access.)_
- [x] Write ADRs for positioning, tenancy model, supported scanners, deprecations, and frontend approach.
- [x] Governance inventory: maintainers, GitHub org, domain, Docker Hub, PyPI, social accounts, trademark status. _(Inventory done; the maintainer roster and several ownership items are still marked unverified.)_
- [ ] Recruit 5 design partners (MSSPs and lean product-security teams) and interview at least three to test the wedge before the 3.0 architecture is committed.
- [ ] Create GitHub Projects, labels, and milestone definitions.

**Exit criteria**

- Baseline report exists and the suite runs reproducibly.
- At least two maintainers and one reviewer are committed.
- Strategy is signed off by the maintainers.
- At least three design-partner interviews confirm the MSSP/lean-team wedge, or the strategy is revised.

---

### Security patch 2.0.7 (Weeks 1–3, parallel to Phase 0)

**Goal:** Close the known cross-tenant leak and the worst default settings now, on the current Django 4.2 codebase. These fixes must not wait ten weeks behind the platform upgrade.

- [x] Fix [#676](https://github.com/archerysec/archerysec/issues/676) and add two-organization regression tests for every scan-result endpoint. _(The Burp/Arachni export views, organization management and scanner-settings leaks were found later and fixed in the review follow-up. The fix lives on the 2.1/3.0-beta tree; there is no 2.0.x branch yet.)_
- [x] Remove the debug toolbar from base settings and middleware.
- [x] Refuse to start without an explicit `SECRET_KEY`; restrict `ALLOWED_HOSTS`; replace CORS-allow-all with an allowlist.
- [x] Run tests on every pull request. _(Implemented on Python 3.12, which is what the tree now requires.)_
- [x] ~~Publish 2.0.7 with a security advisory.~~ **Dropped:** this fork has no 2.0.x user base; the advisories ship with 2.1.0 ([drafts](docs/releases/2.1.0-advisory.md)).

---

### Phase 1: Trustworthy 2.1 (Weeks 3–10)

**Goal:** Ship a secure, supported release that people can install and trust. **No new scanner features in 2.1.** Feature freeze applies except for security fixes.

**Platform**

- [x] Upgrade to Django 5.2 LTS, DRF 3.16, Python 3.12, and PostgreSQL 16.
- [x] Replace `django-background-tasks` with Celery + Redis; add Celery Beat; migrate scheduled tasks.
- [x] Replace CoreAPI/`include_docs_urls` with drf-spectacular and publish an OpenAPI 3 schema.
- [x] Replace abandoned dependencies (`django-easy-pdf`, `xhtml2pdf`, `django-s3-storage`, `PyPDF2`/`PyPDF3`, `django-cryptography`). `jsonfield` remains only as a transitive dependency of `django-notifications-hq`.
- [ ] Replace the `openvas-lib` Git dependency. _(Still pinned for the legacy OMP plugin; retires with the Greenbone/GMP runner in Phase 3. See ADR 0004.)_
- [x] Move to `uv` or current Poetry; commit lockfile; generate an SBOM.
- [ ] Publish signed container images with pinned base images. _(`release.yml` signs keylessly with cosign but has not run on a tag; base images are tag-pinned, not digest-pinned.)_

**Security and trust**

- [x] Building on the 2.0.7 fix for #676, introduce organization-scoped managers/querysets.
- [x] Inventory all `APIView` classes (145 APIView/ViewSet classes) and add object-level authorization. _(Implemented as role permissions plus per-view organization-scoped querysets; there are no DRF `has_object_permission` classes.)_
- [ ] Add two-organization regression tests for every read and write endpoint. _(Broad coverage in `tests/test_tenant_isolation*.py` and `findings/tests`; CI/CD policy endpoints and some dashboards are still untested.)_
- [x] Encrypt Jira, OpenVAS, Burp, and ZAP credentials; migrate existing data.
- [x] Hash API keys; add scopes, expiry, and rotation; migrate existing keys.
- [x] Enable secure cookies, HSTS, and SSL redirect (the other default-setting fixes ship in 2.0.7).
- [x] Add upload size/type limits and API rate limits.

**CI, release, and operations**

- [x] Extend the 2.0.7 PR workflow to Python 3.12 with Ruff, migration check, Docker build, `pip-audit`, and CodeQL.
- [x] Dependabot, release workflow, changelog, and version tagging.
- [x] Multi-stage Docker image: non-root, healthcheck, no `makemigrations` at boot, PostgreSQL 16, Redis, split web/worker.
- [x] Production Compose stack. _(A single `docker-compose.yml` running `settings.production`; no separate profile.)_
- [x] Backup/restore documentation and upgrade guide.

**Documentation**

- [x] Five-minute quickstart, supported-versions matrix, security policy, architecture overview.
- [x] Correct the Python version drift across README, `setup.sh`, and `docs/`.

**Mid-phase gate (Week 6)**

- [x] Django upgrade spike passes the suite, or remaining blockers are enumerated with estimates.
- [x] Tenant-isolation pattern proven on at least three endpoints.
- [x] Data migration estimated within ±30%.
- [ ] Five design-partner interviews completed.
- [x] Go/no-go recommendation written.

**Exit criteria**

- Clean-machine `docker compose up` reaches a first finding in under 10 minutes.
- Zero critical/high dependency vulnerabilities.
- Cross-tenant regression suite is green.
- **2.1 is released** with a security advisory and upgrade notes.

**Deferred to 2.2** (a maintenance release during Phase 2, around week 14)

- [x] SSRF guard and target allowlist/authorization attestation.
- [x] Audit-log foundation for authentication, scans, imports, and triage actions.
- [x] Helm chart skeleton.

---

### Phase 2: One findings model — 3.0-beta (Weeks 11–22)

**Goal:** Replace six parallel result tables with one canonical asset/finding model, a SARIF-first importer SDK, and API v2. The new UI shell moves to Phase 3; in this phase the legacy UI reads from the new model through compatibility views. Releases during this phase are 2.1.x/2.2 maintenance releases, which keeps the four-week cadence honest.

**Data model**

- [x] Introduce `Asset`, `Engagement`, `Scan`, `Finding`, `FindingOccurrence`, `StatusHistory`, `ScannerConfig`, `ImportJob`, and `AuditEvent`.
- [x] Add stable, scanner-agnostic fingerprints for deduplication.
- [x] Add indexes and unique constraints on public IDs, `scan_id`, and fingerprints.
- [x] Fix `created_time = auto_now`; use `auto_now_add` where appropriate.
- [x] Migrate and backfill legacy web/network/static/cloud/pentest/compliance data with dry runs and a rollback plan.
- [ ] Keep compatibility views for old URLs during the transition. _(Old URLs and legacy tables still work, but the legacy UI and upload path do not read the canonical model; no compatibility layer exists.)_

**Importer SDK v2**

- [x] Declarative parser metadata: name, file types, version, supported severities, documentation URL.
- [x] Pure `parse(payload, context) -> Iterable[FindingDTO]` functions with no Django globals or `request` objects.
- [x] SARIF importer as the reference implementation.
- [x] Top 20 tools supported, including ZAP, Trivy, Semgrep, Gitleaks, Bandit, Checkov, dependency-check, Grype, npm audit, and GitLab SAST/SCA. _(21 importers; 10 have real-world fixtures, the rest synthetic.)_
- [x] Golden fixtures checked into the repository; no network-dependent tests.
- [x] `archerysec import --dry-run` CLI with a conformance report.
- [x] Raw report archive for re-parsing and audit. _(Local storage is tested; S3/MinIO is configurable but untested.)_
- [ ] Thread-safety tests for concurrent imports. _(Parsers are tested concurrently; concurrent database imports are not. Uniqueness is enforced by constraints.)_

**Lifecycle and triage**

- [x] Reimport and dedupe: repeated scans update the same finding instead of duplicating it.
- [x] Status model: open, confirmed, false positive, risk accepted, fixed, duplicate, out of scope.
- [ ] Bulk triage, notes, assignment, tags, and saved filters. _(Bulk status, notes and saved filters exist; assignment and tags are single-finding only, and saved filters are stored but not applied server-side.)_
- [x] SLA fields and severity normalization (Critical/High/Medium/Low/Info).
- [x] Risk acceptance with owner, justification, and expiry.

**API v2**

- [x] OpenAPI 3 as the source of truth; generated SDKs are possible.
- [x] Pagination, filtering, ordering, and consistent error responses.
- [x] Scoped API keys and per-organization rate limits.
- [x] HMAC-signed webhooks for imports, findings, and status changes.
- [x] Audit-log API for organization administrators (on the 2.2 audit-log foundation).

**Exit criteria**

- [x] 20 importers achieve >99% success on the golden fixture suite.
- [x] Reimporting the same report is idempotent.
- [ ] Five design partners are using 3.0-beta.
- [ ] The scanner-runner security design is reviewed and approved (see Phase 3).
- [x] No cross-tenant access is possible in the regression suite.
- [ ] **3.0-beta is released** with a migration guide.

---

### Phase 3: The wedge — 3.0 GA (Weeks 23–36)

**Goal:** Make ArcherySec the obvious choice for multi-tenant MSSPs and lean security teams: hard isolation, SSO, orchestrated scanning, risk-based prioritization, and client-ready reporting.

**Multi-tenant operations**

- [ ] Organization switching and a cross-organization rollup for MSSP staff.
- [ ] Per-organization branding, logo, report header, and retention policy.
- [ ] Granular RBAC (admin, analyst, viewer, client viewer, MSSP operator).
- [ ] OIDC/SAML SSO, MFA, and audit-log export.
- [ ] Tenant-isolation tests run in CI on every PR.

**Scanning and orchestration**

- [ ] Before any code: a reviewed scanner-runner security design. A worker that can start containers has Docker-socket or Kubernetes API access, which is root-equivalent. The design must cover isolation (Kubernetes Jobs, rootless containers, or gVisor), a scoped service account, egress policy, and resource limits.
- [ ] Celery workers launch ephemeral scanner containers: ZAP, nuclei, Trivy, Semgrep, Gitleaks, and Nmap.
- [ ] Scan profiles, schedules, concurrency limits, and target rate limits.
- [ ] Target authorization attestation and allowlist enforcement.
- [ ] Replace the legacy OpenVAS Manager integration with a containerized Greenbone scanner driven over GMP.
- [ ] Retire or demote Arachni, Burp REST launcher, and Selenium auth scanning.
- [ ] Keep report import as the universal fallback for any scanner not run by ArcherySec.

**Integrations and CI/CD**

- [ ] GitHub Action and GitLab CI component for upload, gating, and PR/MR comments.
- [ ] Policy-as-code: fail on new critical/high findings, SLA breach, or forbidden scanner state.
- [ ] Two-way Jira synchronization; one-way (ArcherySec → tracker) GitHub Issues and GitLab Issues.
- [ ] Slack/Teams notifications and HMAC webhooks.
- [ ] Migration/import path from DefectDojo to reduce switching costs.

**Reporting and risk**

- [ ] WeasyPrint client-branded PDF reports and executive summaries.
- [ ] MTTR, SLA compliance, open-risk trend, and scanner coverage dashboards.
- [ ] Explainable risk score: CVSS + EPSS + CISA KEV + asset criticality + exposure.
- [ ] Closed-loop remediation: ticket → fix → retest → auto-close → reopen on regression.

**UI shell**

- [ ] Tailwind + HTMX shell; no full SPA rewrite at this stage.
- [ ] New dashboard: risk trend, open findings by severity, SLA breaches, scan health.
- [ ] Findings table with bulk actions, saved views, and keyboard shortcuts.
- [ ] Import wizard with parser detection and dry-run preview.
- [ ] Accessibility baseline (keyboard navigation, labels, contrast).
- [ ] Legacy pages remain available behind a feature flag until parity is proven.

**Exit criteria**

- [ ] **3.0 GA is released** with an upgrade guide and a DefectDojo migration guide.
- [ ] 10 organizations are using 3.0 in production or pilot.
- [ ] At least two maintainers and three regular contributors are active.
- [ ] The four-week release cadence has held for three consecutive releases.

---

### Phase 4: Scale and community — 3.1+ (Week 37 onward)

**Scale**

- [ ] HA deployment guidance, healthchecks, and SLOs.
- [ ] Distributed scan workers only if design partners require them.
- [ ] Integration marketplace and a documented connector API.
- [ ] ASPM groundwork: asset graph, posture scoring, and broader integrations.
- [ ] SCIM provisioning (requires stable SSO from 3.0).
- [ ] GitHub Issues and GitLab Issues two-way synchronization, if design partners need it.

**Optional AI triage (after 3.0 GA)**

- [ ] Opt-in, tenant-local dedupe clustering and severity normalization.
- [ ] Remediation suggestions with human-in-the-loop review.
- [ ] No customer data leaves the tenant without explicit consent.

**Community**

- [ ] Monthly releases and a public changelog.
- [ ] Parser contribution program with good-first-issues and reviewed fixtures.
- [ ] Rebuilt documentation site, demo environment, and video quickstart.
- [ ] Security advisories, CVE process, and a maintainer ladder.
- [ ] Conference talks and design-partner case studies.

**Commercial and governance**

- [ ] Evaluate hosted service, support SLAs, and open-core options with legal counsel.
- [ ] Publish `GOVERNANCE.md`, `CONTRIBUTING.md`, and a public roadmap review cadence.
- [ ] Convert design partners into paying pilots without forking the product per customer.

---

## 8. Workstreams

| Workstream                     | Phase 0                                   | Phase 1 (2.1)                                                       | Phase 2 (3.0-beta)                                                                                | Phase 3 (3.0 GA)                                               | Phase 4 (3.x)                       |
| ------------------------------ | ----------------------------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- | ----------------------------------- |
| **Security and trust**         | Baseline audit, issue triage; 2.0.7 patch | Tenant isolation, secrets, API keys                                 | Security tests in CI; 2.2 SSRF guard and audit log; audit log API; scanner-runner security design | SSO, MFA, RBAC, tenant-isolation CI                            | Continuous disclosure and review    |
| **Platform**                   | Runtime inventory                         | Django 5.2, DRF 3.16, Python 3.12, PostgreSQL 16, Celery, OpenAPI 3 | New schema, importer SDK                                                                          | Scale and performance                                          | HA and distributed workers          |
| **Data and findings**          | Schema assessment                         | Migration estimate                                                  | Canonical model, backfill, dedupe                                                                 | Risk scoring, SLA, lifecycle                                   | Asset graph, ASPM groundwork        |
| **Imports and parsers**        | Parser inventory                          | Keep legacy stable                                                  | SARIF + top 20 tools, golden fixtures                                                             | Marketplace and connector API                                  | Community parser program            |
| **Scanning and orchestration** | Scanner inventory                         | No new scanners                                                     | Container runner design                                                                           | Ephemeral scan jobs, profiles                                  | Distributed execution               |
| **API and integrations**       | API inventory                             | OpenAPI 3, scoped keys                                              | API v2, webhooks                                                                                  | GitHub, GitLab, Jira, Slack/Teams                              | Integration marketplace             |
| **UX and reporting**           | UI assessment                             | Fix critical UX/security issues                                     | Legacy UI on compatibility views                                                                  | HTMX shell, findings table, client-branded reports, dashboards | Polish and accessibility            |
| **Operations and release**     | Docker baseline; CI on PRs                | CI, images, healthchecks                                            | Helm skeleton (2.2), migration guide                                                              | SLOs, backups, upgrade path                                    | HA guidance                         |
| **Community and docs**         | Governance inventory                      | Quickstart, security policy                                         | Design-partner beta                                                                               | Migration guide, case studies                                  | Monthly cadence, contributor ladder |
| **Commercial and governance**  | Design-partner interviews                 | Pricing hypothesis                                                  | Beta agreements                                                                                   | Paid pilots                                                    | Hosted/open-core decision           |

---

## 9. Target architecture

### Runtime

- Python 3.12, Django 5.2 LTS, DRF 3.16, drf-spectacular.
- PostgreSQL 16, Redis 7, Celery + Celery Beat.
- S3/MinIO for raw reports and attachments.
- Gunicorn, Whitenoise, WeasyPrint, Sentry/OpenTelemetry.
- Docker Compose for small deployments; Helm for Kubernetes.

### Services

| Service                           | Responsibility                                             |
| --------------------------------- | ---------------------------------------------------------- |
| `web`                             | UI, API, authentication, import orchestration              |
| `worker`                          | Imports, notifications, report generation, background jobs |
| `beat`                            | Scheduled scans and maintenance tasks                      |
| `scanner-runner`                  | Ephemeral scanner containers with resource limits          |
| `ai-worker` (optional, after 3.0) | Opt-in triage assistance, tenant-local                     |

### Data model

```mermaid
flowchart LR
    O[Organization] --> A[Asset]
    A --> E[Engagement]
    E --> S[Scan]
    S --> F[Finding]
    F --> OCC[FindingOccurrence]
    F --> H[StatusHistory]
    S --> J[ImportJob]
    SC[ScannerConfig] --> S
    O --> AU[AuditEvent]
```

`Finding` is the canonical, deduplicated issue. `FindingOccurrence` records where and when a scanner observed it. `StatusHistory` captures triage and lifecycle changes. `ImportJob` stores parser version, raw report location, counts, and errors.

### Importer SDK shape

```python
class Importer:
    name = "trivy"
    display_name = "Trivy"
    file_types = (".json",)
    version = "1.0"

    def parse(self, payload: bytes, context: ImportContext) -> Iterable[FindingDTO]:
        ...
```

Importers must be pure, testable, and free of Django globals or `request` objects. They receive an `ImportContext` with organization, project, scanner, and import metadata.

### Security invariants

- Every read and write is organization-scoped by default; bypass requires an explicit, reviewed permission.
- API keys are hashed, scoped, expiring, and revocable.
- Scanner and integration secrets are encrypted at rest with a key from the environment or KMS.
- No debug toolbar, default secret, wildcard host, or permissive CORS in production.
- Uploads are size/type limited and parsed defensively; scanning targets pass an authorization/allowlist check.
- Workers that launch scanner containers never hold host-root-equivalent access without the approved isolation design (scoped Kubernetes service account, rootless runtime, or gVisor) and an egress policy.
- Authentication, imports, scans, triage, and exports emit audit events.

---

## 10. Effort and team

Estimates assume senior engineers familiar with Django and a part-time DevOps/security reviewer. They are planning ranges, not commitments.

| Scope                               | Effort                    | Calendar        | Team                                    |
| ----------------------------------- | ------------------------- | --------------- | --------------------------------------- |
| Phase 0: baseline and decision      | 1–2 weeks                 | Weeks 1–2       | 1 engineer                              |
| 2.0.7 security patch                | 1–2 weeks                 | Weeks 1–3       | 1 engineer                              |
| Phase 1: Trustworthy 2.1            | 6–8 weeks                 | Weeks 3–10      | 2 engineers + part-time DevOps/security |
| Phase 2: One findings model         | 10–12 weeks               | Weeks 11–22     | 2 engineers + 1 frontend                |
| Phase 3: Wedge and 3.0 GA           | 12–14 weeks               | Weeks 23–36     | 2–3 engineers + designer/DevOps         |
| **Credible 3.0**                    | **~30–36 engineer-weeks** | **8–10 months** | **2–3 FTE**                             |
| **Committed plan (2.0.7 + 2.1)**    | ~9–12 weeks               | 2–3 months      | 1–2 FTE                                 |
| Full parity with DefectDojo/Faraday | 20+ engineer-years        | —               | Not recommended                         |

### Staffing plan

- **Maintainer/tech lead:** architecture, security review, release management, community.
- **Two senior full-stack engineers:** Django, data migration, importers, API, UI.
- **Part-time DevOps/SRE:** CI, containers, Helm, backups, observability.
- **Part-time security reviewer:** threat model, tenant isolation, secrets, disclosure.
- **Optional frontend engineer (Phase 2–3):** design system, findings workbench, accessibility.
- **Optional product/community lead:** design partners, docs, pricing, talks.

### Funding and sustainability

- Budget is intentionally not specified here. Use contractor rates for any gap and add a 20% contingency for dependency surprises.
- Funding options to evaluate in Phase 3: sponsorship, support contracts, hosted service, open-core, or foundation stewardship.
- Do not start Phase 2 without committed maintainer capacity for at least six months.

---

## 11. KPIs

| Metric                                       | Baseline             | Target                                                        | When              |
| -------------------------------------------- | -------------------- | ------------------------------------------------------------- | ----------------- |
| Clean install to first finding               | Unknown              | < 10 minutes                                                  | 2.1               |
| CI duration on a PR                          | Not running          | < 10 minutes                                                  | 2.1               |
| Critical/high dependency vulnerabilities     | Unknown              | 0                                                             | 2.1               |
| Endpoints with cross-tenant regression tests | ~0                   | Scan-result endpoints / 100% of read/write endpoints          | 2.0.7 / 2.1       |
| Release cadence                              | ~19 months           | Every 4 weeks (2.1.x/2.2 maintenance releases during Phase 2) | After 2.1         |
| Supported importers                          | ~30 legacy, untested | 20 with golden fixtures                                       | 3.0-beta          |
| Import success rate on fixtures              | Unknown              | > 99%                                                         | 3.0-beta          |
| Idempotent reimport                          | Not supported        | 100%                                                          | 3.0-beta          |
| Design partners                              | 0                    | 5 beta / 10 GA                                                | 3.0-beta / 3.0 GA |
| Organizations in production or pilot         | Unknown              | 10                                                            | 3.0 GA            |
| Active maintainers                           | 1                    | 2 + 3 regular contributors                                    | 3.0 GA            |
| PR turnaround                                | Unknown              | < 7 days                                                      | 3.0 GA            |
| Findings with SLA/risk score                 | Not tracked          | 100% of new findings                                          | 3.0 GA            |
| p95 page load for core pages                 | Unknown              | < 1 second                                                    | 3.0 GA            |
| Security advisories published                | None                 | Within 7 days of a confirmed fix                              | Continuous        |

Metrics are reviewed monthly. A metric without a data source is a wish; add the instrumentation before reporting it.

---

## 12. Risks and mitigations

| Risk                                                 | Likelihood | Impact   | Mitigation                                                                                                                               |
| ---------------------------------------------------- | ---------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Maintainer burnout or single point of failure        | High       | Critical | Recruit 2 maintainers + reviewer before Phase 2; publish governance; fund maintenance.                                                   |
| Security relapse after 2.1                           | Medium     | Critical | Tenant-isolation tests in CI; threat model per phase; dependency and image scanning; security review for sensitive PRs.                  |
| Scope creep into DefectDojo/Faraday parity           | High       | High     | Enforce non-goals; 20-importer limit; gate criteria; reject features outside the wedge.                                                  |
| Django 5.2 upgrade blocked by abandoned dependencies | Medium     | High     | Six-week spike; replacement matrix; budget buffer; fork/patch only with a maintenance plan.                                              |
| Data migration corrupts legacy findings              | Medium     | High     | Dual-write/backfill, dry runs on anonymized data, row-count reconciliation, backups, rollback plan.                                      |
| Frontend rewrite overruns                            | Medium     | High     | HTMX + Tailwind first; React deferred; no SPA before OpenAPI 3 and the findings model.                                                   |
| Brand, domain, or Docker Hub ownership disputed      | Medium     | High     | Legal review; maintainer agreement; new brand if needed; GPL attribution preserved.                                                      |
| GPL/commercial model conflict                        | Medium     | Medium   | Legal counsel; evaluate AGPL/hosted service/open-core; contributor consent for any relicensing.                                          |
| Scanner abuse, SSRF, or unauthorized targets         | Medium     | Critical | Authorization attestation, allowlists, rate limits, audit logs, sandboxed scanner containers.                                            |
| Scanner runner becomes a host-compromise path        | Medium     | Critical | Approved isolation design before Phase 3 work starts; no Docker socket on web or general workers; scoped service account; egress policy. |
| Legacy parser regressions                            | High       | Medium   | Golden fixtures, parser SDK, conformance suite, deprecate unsupported tools explicitly.                                                  |
| Design partners do not convert                       | Medium     | High     | Interview 5 before Phase 2; define pricing and support early; do not build custom forks.                                                 |
| Release process slips back to ad hoc                 | Medium     | Medium   | Four-week cadence, release checklist, changelog, tagged releases, release manager rotation.                                              |
| Documentation drifts from code again                 | High       | Medium   | Docs-as-code in PRs; versioned quickstart tested in CI; supported-versions matrix.                                                       |

---

## 13. Non-goals

These are explicit to protect focus. Proposing them requires a roadmap change and a gate review.

- **200+ importers.** We support 20 well, plus SARIF, before expanding.
- **Feature parity with DefectDojo or Faraday.** We compete on the multi-tenant, batteries-included wedge.
- **Autonomous pentesting or AI agents.** Optional AI triage only, with human review, and not before 3.0 GA.
- **Full ASPM at launch.** Asset graph, posture scoring, and integrations come after 3.0 GA.
- **Enterprise GRC/ITSM suite.** Integrate with Jira/ServiceNow; do not rebuild them.
- **React/TypeScript rewrite before the findings model.** HTMX + Tailwind is the default.
- **Distributed agent mesh before GA.** Containerized scan jobs first; distributed workers only with evidence.
- **Maintaining dead scanners.** Arachni, legacy OpenVAS Manager (OMP), Burp REST launcher, and Selenium auth scanning are retired or demoted. Network scanning continues through Greenbone over GMP.
- **Per-customer product forks.** Configuration and plugins, not divergent codebases.
- **Windows-native as a first-class deployment.** Linux containers and Docker Compose/Helm are the supported paths; macOS remains a development environment.

---

## 14. Decision gates

The roadmap is conditional. Each gate must be passed explicitly; a missed gate triggers a scope reduction or the maintenance-only fallback.

| Gate                   | Timing                   | Criteria                                                                                                                                                               | If not met                                            |
| ---------------------- | ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| **G0: Baseline**       | End of Phase 0 (Week 2)  | Suite runs reproducibly; baseline report published; 2 maintainers + 1 reviewer committed; strategy signed off; at least 3 design-partner interviews confirm the wedge. | Ship 2.0.7, then switch to maintenance-only or pause. |
| **G1: Feasibility**    | Mid Phase 1 (Week 6)     | Django 5.2 spike passes or blockers are estimated; tenant-isolation pattern proven; data migration estimated ±30%; 5 design-partner interviews completed.              | Reduce scope to 2.1, extend Phase 1, or stop.         |
| **G2: Trustworthy**    | End of Phase 1 (Week 10) | 2.1 released; clean install < 10 minutes; 0 critical/high dependency vulnerabilities; cross-tenant tests green.                                                        | Do not start Phase 2; fix security first.             |
| **G3: Findings model** | End of Phase 2 (Week 22) | 3.0-beta with 20 importers > 99% success; idempotent reimport; 5 design partners; no cross-tenant findings; scanner-runner security design approved.                   | Delay GA; keep legacy UI; re-scope.                   |
| **G4: Wedge**          | End of Phase 3 (Week 36) | 3.0 GA; 10 organizations in production or pilot; 2 maintainers + 3 contributors; four-week cadence held.                                                               | Stay in beta; revisit commercial model.               |

**Fallback:** If G0 or G1 fails and cannot be fixed within four weeks, publish a maintenance/security release, document the supported versions, and either transfer stewardship or archive with a migration guide. An honest sunset is better than a relaunch that cannot be maintained.

---

## 15. Immediate backlog

_Historical: this list predates the phase checklists above, which are the source of truth. See [EXECUTION-STATUS.md](docs/roadmap/EXECUTION-STATUS.md) for current state._

These are the first tickets for act mode. They are ordered by risk, not by feature value.

- [ ] **1. (2.0.7) Fix #676 and add a two-organization regression test for every scan-result endpoint.**
- [ ] **2. Scope `WebScanVulnList`, pentest, Nikto, compliance, and network views by organization; inventory all 132 `APIView` classes.**
- [ ] **3. (2.0.7) Remove debug toolbar from base settings/middleware and create secure production defaults.**
- [ ] **4. Upgrade to Django 5.2 LTS and replace `django-background-tasks` with Celery.**
- [ ] **5. Replace CoreAPI/`include_docs_urls` with drf-spectacular OpenAPI 3.**
- [ ] **6. Hash API keys, add scopes/expiry/rotation, and migrate existing keys.**
- [ ] **7. Encrypt scanner/Jira credentials and remove plaintext fields.**
- [ ] **8. (2.0.7) Run tests on every PR now; (2.1) move CI to Python 3.12 with lint, migration check, Docker build, and `pip-audit`.**
- [ ] **9. Replace network-downloaded test fixtures with checked-in sample reports.**
- [ ] **10. Docker: PostgreSQL 16, non-root, healthcheck, multi-stage, and no `makemigrations` at boot.**
- [ ] **11. Fix `created_time = auto_now`; add indexes and unique constraints on `scan_id` and fingerprints.**
- [ ] **12. Refactor the parser registry to an explicit plugin list with an import context.**
- [ ] **13. Remove parser globals and add a thread-safety test.**
- [ ] **14. Add a SARIF importer with golden-file tests.**
- [ ] **15. Rewrite the docs: supported versions, five-minute quickstart, security policy, and upgrade guide.**

### Definition of done for every ticket

- Tests added or updated, including a regression test for the bug.
- Migration included and reversible where schema changes are involved.
- Security review completed for authentication, authorization, secrets, uploads, or tenancy changes.
- Documentation updated in the same PR.
- Changelog entry added.
- No new critical/high dependency vulnerabilities.

---

## 16. How this roadmap is maintained

- **Review cadence:** monthly, plus a mandatory review at every decision gate.
- **Owner:** the maintainer/tech lead, with sign-off from at least one additional maintainer.
- **Status updates:** checkboxes are updated in the PR that completes the work, not in a separate docs-only PR.
- **Changes:** any change to phases, gates, non-goals, or supported scanners requires a roadmap PR with a one-paragraph rationale.
- **Architecture decisions:** record ADRs under `docs/adr/` as they are made.
- **Release notes:** every release updates `CHANGELOG.md` and links back to the relevant roadmap section.
- **Tracking:** use GitHub Projects with milestones matching the releases (`2.1`, `3.0-beta`, `3.0 GA`).

### Labels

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
| `good first issue` | Scoped, tested, documented contribution                  |

### Roadmap change process

1. Open an issue describing the change and which gate it affects.
2. Add a short ADR if it changes architecture or positioning.
3. Get sign-off from two maintainers.
4. Update this document and the milestone.
5. Announce the change in the release notes.

---

## 17. References

- [ArcherySec repository](https://github.com/archerysec/archerysec)
- [Issue #676: cross-organization IDOR](https://github.com/archerysec/archerysec/issues/676)
- [ArcherySec releases](https://github.com/archerysec/archerysec/releases)
- [DefectDojo repository](https://github.com/DefectDojo/django-DefectDojo)
- [Faraday repository](https://github.com/infobyte/faraday)
- [Django supported releases](https://www.djangoproject.com/download/)
- [Python end-of-life schedule](https://endoflife.date/python)
- [PostgreSQL versioning policy](https://www.postgresql.org/support/versioning/)
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/)
- [SARIF specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- Repository files: `README.md`, `SECURITY.md`, `docs/CONTRIBUTING.md`, `docs/roadmap.md`.

---

## 18. Assumptions and limitations

- **Baseline counts are from a repository grep** (132 `APIView` subclasses, 72 test functions), not a test run.
- **Baseline not yet measured.** The full test suite has not been run in this planning cycle because dependencies are not installed. Phase 0 exists specifically to replace this assumption with data.
- **Weeks are relative.** Calendar dates should be set only after the Phase 0 exit gate and the staffing commitments are confirmed.
- **Estimates are ranges.** They assume two senior engineers, part-time DevOps/security, no major data-migration surprises, and available design partners.
- **Competitive facts are dated.** DefectDojo, Faraday, Django, Python, and PostgreSQL status is as of 2026-12-10; verify before publishing comparisons.
- **Strategy is proposed, not ratified.** The recommended strategy requires maintainer sign-off, especially the GPL/commercial and branding decisions.
- **No transfer of ownership is assumed.** A GPL fork is legal; the ArcherySec name, domain, Docker Hub organization, PyPI package, and social accounts are separate assets. Obtain legal advice before relaunching under the existing brand.
- **Security fixes outrank this plan.** If a new critical vulnerability is disclosed, it preempts the current milestone.
- **This is a living document.** It should be revised at every gate, not treated as a fixed contract.

---

## Document history

| Version | Date       | Change                                                                                                                                                                                                                                                                     |
| ------- | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0.1     | 2026-12-10 | Initial draft based on the repository review and competitive assessment.                                                                                                                                                                                                   |
| 0.2     | 2026-12-10 | Review revisions: 2.0.7 security patch; committed (2.0.7 + 2.1) vs conditional (3.0) plan; phase scope cuts (UI shell to Phase 3, SCIM to 3.1, AI triage after GA, Jira-only two-way sync); scanner-runner security design; Greenbone over GMP; corrected baseline counts. |
| 0.3     | 2026-12-10 | Reconciled Phase 0–2 checkboxes with a code review: unchecked overclaimed items (issue triage, openvas-lib, signed/pinned images, compatibility views, thread-safety, assignment/tags), annotated partial ones, and recorded the follow-up cross-tenant fixes.             |
