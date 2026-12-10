"""OWASP dependency-check JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class DependencyCheckImporter(Importer):
    name = "dependency_check"
    display_name = "OWASP Dependency-Check"
    version = "1.0"
    file_types = (".json",)
    scanner = "dependency-check"
    documentation_url = "https://owasp.org/www-project-dependency-check/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        for dependency in nested(data, "dependencies", default=[]) or []:
            path = dependency.get("filePath") or dependency.get("fileName") or ""
            for vuln in dependency.get("vulnerabilities") or []:
                cvss = nested(vuln, "cvssv3", "baseScore")
                if cvss is None:
                    cvss = nested(vuln, "cvssv2", "score")
                cwes = vuln.get("cwes") or []
                yield FindingDTO(
                    title=vuln.get("name") or "Dependency-Check vulnerability",
                    description=vuln.get("description") or "",
                    remediation=(
                        "Upgrade the affected dependency to a non-vulnerable version."
                    ),
                    severity=normalize_severity(vuln.get("severity")),
                    cvss_score=cvss,
                    rule_id=vuln.get("name") or "",
                    cve=vuln.get("name") if str(vuln.get("name", "")).upper().startswith("CVE-") else "",
                    cwe=", ".join(f"CWE-{item}" for item in cwes),
                    location=path,
                    evidence=(", ".join(vuln.get("references") or []))[:2000],
                    tags=["dependency-check", "dependency"],
                    metadata={"package": dependency.get("fileName")},
                )
