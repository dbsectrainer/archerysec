"""Tenable Nessus XML report importer."""

from __future__ import annotations

import re

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_xml)
from findings.severity import normalize_severity

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


class NessusImporter(Importer):
    name = "nessus"
    display_name = "Tenable Nessus"
    version = "1.0"
    file_types = (".nessus", ".xml")
    scanner = "nessus"
    documentation_url = "https://www.tenable.com/documentation"

    def parse(self, payload, context: ImportContext):
        root = load_xml(payload)
        for report_host in root.iter("ReportHost"):
            host = report_host.get("name") or ""
            for item in report_host.iter("ReportItem"):
                severity = item.get("severity", "0")
                severity = {"4": "critical", "3": "high", "2": "medium", "1": "low", "0": "info"}.get(
                    str(severity), severity
                )
                cve_text = item.get("cve") or ""
                cves = sorted(set(_CVE_RE.findall(cve_text)))
                port = item.get("port", "")
                protocol = item.get("protocol", "")
                location = f"{host}:{port}" if port else host
                if protocol:
                    location += f"/{protocol}"
                cvss = item.get("cvss3_base_score") or item.get("cvss_base_score")
                try:
                    cvss = float(cvss) if cvss is not None else None
                except (TypeError, ValueError):
                    cvss = None
                yield FindingDTO(
                    title=item.get("pluginName") or "Nessus finding",
                    description=item.findtext("description") or "",
                    remediation=item.findtext("solution") or "",
                    severity=normalize_severity(severity),
                    cvss_score=cvss,
                    rule_id=item.get("pluginID") or "",
                    cve=", ".join(cves),
                    cwe=item.get("cwe") or "",
                    location=location,
                    evidence=item.findtext("plugin_output") or "",
                    tags=["nessus", item.get("risk_factor") or ""],
                    metadata={"host": host, "port": port, "protocol": protocol},
                )
