"""Burp Suite XML report importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_xml, nested)
from findings.severity import normalize_severity


class BurpImporter(Importer):
    name = "burp"
    display_name = "Burp Suite"
    version = "1.0"
    file_types = (".xml",)
    scanner = "burp"
    documentation_url = "https://portswigger.net/burp/documentation"

    def parse(self, payload, context: ImportContext):
        root = load_xml(payload)
        for issue in root.iter("issue"):
            host = issue.findtext("host") or ""
            path = issue.findtext("path") or ""
            location_hint = issue.findtext("location") or ""
            location = f"{host}{path}"
            if location_hint:
                location = f"{location} ({location_hint})"
            cwe = ""
            for text in (issue.findtext("vulnerabilityClassifications") or "").splitlines():
                if "CWE" in text:
                    cwe = text.strip()
                    break
            yield FindingDTO(
                title=issue.findtext("name") or "Burp finding",
                description=issue.findtext("issueBackground") or issue.findtext("issueDetail") or "",
                remediation=issue.findtext("remediationBackground") or "",
                severity=normalize_severity(issue.findtext("severity")),
                rule_id=issue.findtext("type") or "",
                cwe=cwe,
                location=location,
                evidence=issue.findtext("issueDetail") or "",
                tags=["burp", issue.findtext("confidence") or ""],
                metadata={"host": host, "path": path},
            )
