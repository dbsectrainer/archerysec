"""OWASP ZAP JSON report importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


def _alerts(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and "site" in data:
        alerts = []
        for site in data.get("site") or []:
            alerts.extend(site.get("alerts") or [])
        return alerts
    if isinstance(data, dict) and "alerts" in data:
        return data.get("alerts") or []
    return []


class ZapImporter(Importer):
    name = "zap"
    display_name = "OWASP ZAP"
    version = "1.0"
    file_types = (".json",)
    scanner = "zap"
    documentation_url = "https://www.zaproxy.org/docs/"

    def parse(self, payload, context: ImportContext):
        for alert in _alerts(load_json(payload)):
            if not isinstance(alert, dict):
                continue
            severity_text = alert.get("riskdesc") or alert.get("risk") or alert.get("riskcode")
            if isinstance(severity_text, str):
                severity_text = severity_text.split(" (", 1)[0]
            if str(severity_text).isdigit():
                severity_text = {"3": "high", "2": "medium", "1": "low", "0": "info"}.get(
                    str(severity_text), "unknown"
                )
            severity = normalize_severity(severity_text)
            instances = alert.get("instances") or [{}]
            for instance in instances:
                if not isinstance(instance, dict):
                    instance = {}
                location = instance.get("uri") or alert.get("url") or ""
                evidence = instance.get("evidence") or instance.get("attack") or ""
                method = instance.get("method", "")
                param = instance.get("param", "")
                if param:
                    evidence = (evidence + f" ({method} {param})").strip()
                yield FindingDTO(
                    title=alert.get("name") or alert.get("alert") or "ZAP finding",
                    description=alert.get("desc") or alert.get("description") or "",
                    remediation=alert.get("solution") or "",
                    severity=severity,
                    rule_id=str(alert.get("pluginid") or alert.get("id") or ""),
                    cwe=f"CWE-{alert.get('cweid')}" if alert.get("cweid") else "",
                    location=location,
                    evidence=evidence,
                    tags=["zap"],
                    metadata={
                        "confidence": alert.get("confidence"),
                        "reference": alert.get("reference"),
                        "wascid": alert.get("wascid"),
                    },
                )
