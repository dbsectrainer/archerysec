"""Nuclei JSONL importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json_lines, nested)
from findings.severity import normalize_severity


class NucleiImporter(Importer):
    name = "nuclei"
    display_name = "Nuclei"
    version = "1.0"
    file_types = (".jsonl", ".json", ".txt")
    scanner = "nuclei"
    documentation_url = "https://docs.projectdiscovery.io/tools/nuclei/overview"

    def parse(self, payload, context: ImportContext):
        for result in load_json_lines(payload):
            info = result.get("info") or {}
            classification = info.get("classification") or {}
            tags = info.get("tags") or []
            if isinstance(tags, str):
                tags = [tag.strip() for tag in tags.split(",") if tag.strip()]
            cves = classification.get("cve-id") or []
            cwes = classification.get("cwe-id") or []
            if isinstance(cves, str):
                cves = [cves]
            if isinstance(cwes, str):
                cwes = [cwes]
            yield FindingDTO(
                title=info.get("name") or result.get("template-id") or "Nuclei finding",
                description=info.get("description") or "",
                remediation=info.get("remediation") or "",
                severity=normalize_severity(info.get("severity")),
                cvss_score=classification.get("cvss-score"),
                rule_id=result.get("template-id") or "",
                cve=", ".join(str(item) for item in cves),
                cwe=", ".join(str(item) for item in cwes),
                location=result.get("matched-at") or result.get("host") or "",
                evidence=str(result.get("extracted-results") or result.get("matcher-name") or ""),
                tags=["nuclei", *[str(tag) for tag in tags]],
                metadata={"type": result.get("type"), "host": result.get("host")},
            )
