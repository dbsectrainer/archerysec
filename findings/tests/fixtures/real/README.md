# Real-world importer fixtures

These files are unmodified public scanner reports from
[`archerysec/report-sample`](https://github.com/archerysec/report-sample)
(main branch, retrieved 2026-12-10). They exercise the importers against
real-world schemas; the small hand-written fixtures in each importer's
directory remain the deterministic conformance fixtures.

Source files:

- `bandit.json` — `Bandit/bandit_report.json`
- `burp.xml` — `Burp/Burp_Report.xml`
- `gitlab_dependency_scanning.json` — `Gitlab/gl-dependency-scanning-report.json`
- `gitlab_sast.json` — `Gitlab/gl-sast-report.json`
- `grype.json` — `grype/grype-report.json`
- `npm_audit.json` — `Npmaudit/npm_audit_report.json`
- `openvas.xml` — `Openvas/openvas.xml`
- `semgrep.json` — `Semgrep/semgrep-WebGoat.json`
- `trivy.json` — `Trivy/trivy_results.json`
- `tfsec.json` — `tfsec/tfsec_report.json`

The upstream repository has no license file at the time of import; these are
scanner output reports used for interoperability testing. Confirm
redistribution terms before publishing a release artifact that includes them.
