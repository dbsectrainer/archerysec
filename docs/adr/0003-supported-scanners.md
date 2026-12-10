# ADR 0003: Supported scanners

- **Status:** Accepted
- **Date:** 2026-12-10

## Context

ArcherySec carries many scanner integrations of varying age. Several are
version-coupled, abandoned, or require a browser/agent on the web host:
Arachni, the legacy OpenVAS Manager (OMP, port 9390), the Burp REST launcher,
and Selenium-based authenticated scanning. Keeping all of them is a security
and maintenance liability.

## Decision

**Curated scanning workflows (first-class):**

- OWASP ZAP
- Burp Suite (report import and the supported REST integration while it
  remains maintained)
- OpenVAS/Greenbone (legacy OMP during 2.x; containerized GMP in Phase 3)
- Nmap / Nmap Vulners
- Nikto (report import; launcher retained until the Phase 3 runner lands)
- SSLScan

**Universal fallback:** report import. Any scanner can contribute findings by
uploading a supported report; import is the long-term integration path.

**Retire or demote:** Arachni, legacy OMP, Burp REST launcher, Selenium
authenticated scanning. They remain available in 2.x for compatibility but
are not extended and are removed or demoted in Phase 3.

**Importers:** SARIF first, then the top 20 tools used by our users
(ZAP, Trivy, Semgrep, Gitleaks, Bandit, Checkov, dependency-check, Grype,
npm audit, GitLab SAST/SCA, and similar). Quality and golden fixtures beat
parser count.

## Consequences

- No new scanner features in 2.1; security fixes only.
- Each supported scanner must have a golden fixture and an owner.
- The Phase 3 scanner runner must be designed before any container-launching
  worker ships; Docker-socket access is root-equivalent.
- Users of retired scanners keep a report-import path.

## Alternatives considered

- Maintain everything: rejected as unsustainable.
- Drop scanning entirely and compete as a pure manager: rejected; scanning is
  the product's differentiator for the target audience.
