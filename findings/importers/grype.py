"""Grype JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class GrypeImporter(Importer):
    name = "grype"
    display_name = "Grype"
    version = "1.0"
    file_types = (".json",)
    scanner = "grype"
    documentation_url = "https://github.com/anchore/grype"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        for match in nested(data, "matches", default=[]) or []:
            vuln = match.get("vulnerability") or {}
            artifact = match.get("artifact") or {}
            locations = artifact.get("locations") or [{}]
            loc = locations[0] if locations else {}
            path = loc.get("path") or artifact.get("name") or ""
            package = artifact.get("name") or ""
            fixed = nested(vuln, "fix", "versions", default=[]) or []
            cvss = None
            for cvss_entry in vuln.get("cvss") or []:
                score = nested(cvss_entry, "metrics", "baseScore")
                if score is not None:
                    cvss = score
                    break
            yield FindingDTO(
                title=vuln.get("description") or vuln.get("id") or "Grype vulnerability",
                description=vuln.get("description") or "",
                remediation=(
                    f"Upgrade {package} {artifact.get('version', '')} to "
                    + (", ".join(fixed) if fixed else "a fixed version")
                ).strip(),
                severity=normalize_severity(vuln.get("severity")),
                cvss_score=cvss,
                rule_id=vuln.get("id") or "",
                cve=vuln.get("id") if str(vuln.get("id", "")).upper().startswith("CVE-") else "",
                location=f"{path}:{package}" if package else path,
                evidence=(", ".join(vuln.get("urls") or []))[:2000],
                tags=["grype", artifact.get("type") or ""],
                metadata={"package": package, "version": artifact.get("version")},
            )
