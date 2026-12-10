"""Semgrep JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class SemgrepImporter(Importer):
    name = "semgrep"
    display_name = "Semgrep"
    version = "1.0"
    file_types = (".json",)
    scanner = "semgrep"
    documentation_url = "https://semgrep.dev/docs/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        for result in nested(data, "results", default=[]) or []:
            extra = result.get("extra") or {}
            metadata = extra.get("metadata") or {}
            path = result.get("path") or nested(result, "location", "path") or ""
            start = nested(result, "start", "line") or nested(extra, "start", "line")
            location = f"{path}:{start}" if path and start else path
            cwe = metadata.get("cwe") or []
            if isinstance(cwe, str):
                cwe = [cwe]
            tags = metadata.get("tags") or []
            if isinstance(tags, str):
                tags = [tags]
            yield FindingDTO(
                title=extra.get("message") or result.get("check_id") or "Semgrep finding",
                description=extra.get("message") or "",
                remediation=extra.get("fix") or metadata.get("remediation") or "",
                severity=normalize_severity(extra.get("severity")),
                rule_id=result.get("check_id") or "",
                cwe=", ".join(str(item) for item in cwe),
                location=location,
                evidence=extra.get("lines") or "",
                tags=["semgrep", *[str(t) for t in tags]],
                metadata={"engine": result.get("engine_kind", "semgrep"), "path": path},
            )
