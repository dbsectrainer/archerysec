"""tfsec JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class TfsecImporter(Importer):
    name = "tfsec"
    display_name = "tfsec"
    version = "1.0"
    file_types = (".json",)
    scanner = "tfsec"
    documentation_url = "https://aquasecurity.github.io/tfsec/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        for result in nested(data, "results", default=[]) or []:
            location_info = result.get("location") or {}
            filename = location_info.get("filename") or ""
            start = location_info.get("start_line")
            end = location_info.get("end_line")
            location = filename
            if filename and start:
                location = f"{filename}:{start}"
                if end and end != start:
                    location += f"-{end}"
            links = result.get("links") or []
            yield FindingDTO(
                title=result.get("rule_description") or result.get("rule_id") or "tfsec finding",
                description=result.get("description") or "",
                remediation=result.get("resolution") or "",
                severity=normalize_severity(result.get("severity")),
                rule_id=result.get("long_id") or result.get("rule_id") or "",
                location=location,
                evidence=str(result.get("resource") or ""),
                tags=["tfsec", "iac"],
                metadata={"links": links},
            )
