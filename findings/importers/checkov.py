"""Checkov JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class CheckovImporter(Importer):
    name = "checkov"
    display_name = "Checkov"
    version = "1.0"
    file_types = (".json",)
    scanner = "checkov"
    documentation_url = "https://www.checkov.io/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        results = data if isinstance(data, dict) else {}
        failed = nested(results, "results", "failed_checks", default=None)
        checks = failed if failed is not None else results.get("failed_checks", [])
        if not checks and isinstance(data, list):
            for item in data:
                checks.extend(nested(item, "results", "failed_checks", default=[]) or [])
        for check in checks or []:
            path = check.get("file_path") or check.get("repo_file_path") or ""
            line_range = check.get("file_line_range") or []
            location = path
            if line_range:
                location = f"{path}:{line_range[0]}-{line_range[-1]}" if path else ""
            yield FindingDTO(
                title=check.get("check_name") or check.get("check_id") or "Checkov finding",
                description=check.get("check_name") or "",
                remediation=check.get("guideline") or "",
                severity=normalize_severity(check.get("severity") or "medium"),
                rule_id=check.get("check_id") or "",
                location=location,
                evidence=str(check.get("resource") or ""),
                tags=["checkov", "iac", str(check.get("check_type", ""))],
                metadata={"resource": check.get("resource"), "check_type": check.get("check_type")},
            )
