"""Snyk test JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class SnykImporter(Importer):
    name = "snyk"
    display_name = "Snyk"
    version = "1.0"
    file_types = (".json",)
    scanner = "snyk"
    documentation_url = "https://docs.snyk.io/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        for vuln in nested(data, "vulnerabilities", default=[]) or []:
            identifiers = vuln.get("identifiers") or {}
            cves = identifiers.get("CVE") or []
            cwes = identifiers.get("CWE") or []
            package = vuln.get("packageName") or ""
            version = vuln.get("version") or ""
            cve = cves[0] if cves else ""
            yield FindingDTO(
                title=vuln.get("title") or vuln.get("id") or "Snyk vulnerability",
                description=vuln.get("description") or "",
                remediation=(
                    "Upgrade the dependency."
                    if vuln.get("upgradePath")
                    else "No automatic upgrade is available; review the dependency."
                ),
                severity=normalize_severity(vuln.get("severity")),
                rule_id=vuln.get("id") or "",
                cve=cve,
                cwe=", ".join(cwes),
                location=f"{package}@{version}" if package else "",
                evidence=vuln.get("url") or "",
                tags=["snyk", "dependency"],
                metadata={"package": package, "version": version},
            )
