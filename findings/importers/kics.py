"""KICS JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class KicsImporter(Importer):
    name = "kics"
    display_name = "KICS"
    version = "1.0"
    file_types = (".json",)
    scanner = "kics"
    documentation_url = "https://docs.kics.io/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        for query in nested(data, "queries", default=[]) or []:
            query_id = query.get("query_id") or ""
            name = query.get("query_name") or query_id or "KICS finding"
            severity = normalize_severity(query.get("severity"))
            for file_info in query.get("files") or []:
                filename = file_info.get("file_name") or ""
                line = file_info.get("line")
                location = f"{filename}:{line}" if filename and line else filename
                yield FindingDTO(
                    title=name,
                    description=file_info.get("issue_type") or query.get("description") or "",
                    remediation=f"Expected: {file_info.get('expected_value')}" if file_info.get("expected_value") else "",
                    severity=severity,
                    rule_id=query_id,
                    location=location,
                    evidence=str(file_info.get("actual_value") or ""),
                    tags=["kics", "iac"],
                    metadata={"query_name": name, "platform": query.get("platform")},
                )
