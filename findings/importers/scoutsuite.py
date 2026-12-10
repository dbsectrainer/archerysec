"""ScoutSuite JSON importer for cloud configuration findings."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class ScoutSuiteImporter(Importer):
    name = "scoutsuite"
    display_name = "ScoutSuite"
    version = "1.0"
    file_types = (".json",)
    scanner = "scoutsuite"
    documentation_url = "https://github.com/nccgroup/ScoutSuite"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        services = nested(data, "services", default={}) or {}
        for service_name, service in services.items():
            findings = (service or {}).get("findings") or {}
            for finding_id, finding in findings.items():
                if not isinstance(finding, dict):
                    continue
                yield FindingDTO(
                    title=finding.get("description") or finding_id,
                    description=finding.get("rationale") or finding.get("description") or "",
                    remediation=finding.get("remediation") or "",
                    severity=normalize_severity(finding.get("severity") or "medium"),
                    rule_id=finding_id,
                    location=f"{service_name}:{finding_id}",
                    evidence=str(finding.get("path") or ""),
                    tags=["scoutsuite", "cloud", service_name],
                    metadata={"service": service_name, "dashboard_name": finding.get("dashboard_name")},
                )
