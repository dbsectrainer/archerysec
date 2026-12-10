"""Bandit JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class BanditImporter(Importer):
    name = "bandit"
    display_name = "Bandit"
    version = "1.0"
    file_types = (".json",)
    scanner = "bandit"
    documentation_url = "https://bandit.readthedocs.io/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        for issue in nested(data, "results", default=[]) or []:
            filename = issue.get("filename") or ""
            line = issue.get("line_number")
            location = f"{filename}:{line}" if filename and line else filename
            cwe = nested(issue, "issue_cwe", "id", default="")
            yield FindingDTO(
                title=issue.get("issue_text") or issue.get("test_name") or "Bandit finding",
                description=issue.get("issue_text") or "",
                remediation=issue.get("more_info") or "",
                severity=normalize_severity(issue.get("issue_severity")),
                rule_id=issue.get("test_id") or "",
                cwe=f"CWE-{cwe}" if cwe else "",
                location=location,
                evidence=issue.get("code") or "",
                tags=["bandit", str(issue.get("issue_confidence", "")).lower()],
                metadata={"test_name": issue.get("test_name"), "filename": filename},
            )
