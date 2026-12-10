"""Gitleaks JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)


class GitleaksImporter(Importer):
    name = "gitleaks"
    display_name = "Gitleaks"
    version = "1.0"
    file_types = (".json",)
    scanner = "gitleaks"
    documentation_url = "https://github.com/gitleaks/gitleaks"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        leaks = data if isinstance(data, list) else nested(data, "leaks", default=[]) or []
        for leak in leaks:
            if not isinstance(leak, dict):
                continue
            path = leak.get("File") or leak.get("file") or ""
            line = leak.get("StartLine") or leak.get("startLine")
            location = f"{path}:{line}" if path and line else path
            yield FindingDTO(
                title=leak.get("Description") or leak.get("RuleID") or "Potential secret",
                description=(
                    "A potential secret was detected in source control. Rotate the "
                    "credential and remove it from history."
                ),
                remediation="Rotate the leaked credential and purge the file from history.",
                severity="high",
                rule_id=leak.get("RuleID") or "",
                location=location,
                evidence=str(leak.get("Match") or "")[:2000],
                tags=["secret", "gitleaks"],
                metadata={
                    "commit": leak.get("Commit"),
                    "author": leak.get("Author"),
                    "date": leak.get("Date"),
                },
            )
