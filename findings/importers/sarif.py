"""SARIF 2.1.0 reference importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


def _tags(properties):
    tags = nested(properties, "tags", default=[]) or []
    if isinstance(tags, str):
        tags = [tags]
    return [str(tag) for tag in tags]


def _cve_from_tags(tags):
    for tag in tags:
        lowered = tag.lower()
        if lowered.startswith(("cve-", "cve:")):
            return tag.split(":", 1)[-1] if ":" in tag else tag
    return ""


def _cwe_from_tags(tags):
    for tag in tags:
        if tag.lower().startswith(("cwe-", "cwe:")):
            return tag.split(":", 1)[-1] if ":" in tag else tag
    return ""


class SarifImporter(Importer):
    name = "sarif"
    display_name = "SARIF 2.1.0"
    version = "2.1.0"
    file_types = (".sarif", ".json")
    scanner = "sarif"
    documentation_url = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        runs = nested(data, "runs", default=[]) or []
        for run in runs:
            driver = nested(run, "tool", "driver", default={}) or {}
            rules = {
                rule.get("id"): rule
                for rule in (nested(driver, "rules", default=[]) or [])
                if isinstance(rule, dict) and rule.get("id")
            }
            tool_name = driver.get("name") or context.scanner
            for result in nested(run, "results", default=[]) or []:
                if not isinstance(result, dict):
                    continue
                rule_id = result.get("ruleId") or nested(result, "rule", "id", default="")
                rule = rules.get(rule_id, {})
                props = result.get("properties") or rule.get("properties") or {}
                tags = _tags(props)
                level = result.get("level") or nested(rule, "defaultConfiguration", "level")
                severity = {
                    "error": "high",
                    "warning": "medium",
                    "note": "low",
                    "none": "info",
                }.get(str(level).lower(), "unknown")
                security_severity = props.get("security-severity")
                if security_severity is not None:
                    severity = normalize_severity(security_severity)

                message = nested(result, "message", "text", default="") or ""
                if not message:
                    message = nested(rule, "shortDescription", "text", default="")
                description = nested(rule, "fullDescription", "text", default="") or message

                locations = nested(result, "locations", default=[]) or []
                physical = nested(locations, 0, "physicalLocation", default={}) or {}
                uri = nested(physical, "artifactLocation", "uri", default="") or ""
                start_line = nested(physical, "region", "startLine", default=None)
                end_line = nested(physical, "region", "endLine", default=None)
                location = uri
                if uri and start_line:
                    location = f"{uri}:{start_line}"
                    if end_line and end_line != start_line:
                        location += f"-{end_line}"
                evidence = nested(physical, "region", "snippet", "text", default="") or ""

                remediation = nested(rule, "help", "text", default="") or ""
                fixes = nested(result, "fixes", default=[]) or []
                if not remediation and fixes:
                    remediation = nested(fixes, 0, "description", "text", default="") or ""

                cve = _cve_from_tags(tags)
                cwe = _cwe_from_tags(tags)
                yield FindingDTO(
                    title=(nested(rule, "name", default="") or message or rule_id or "SARIF finding")[:512],
                    description=description,
                    remediation=remediation,
                    severity=severity,
                    rule_id=str(rule_id or ""),
                    cve=cve,
                    cwe=cwe,
                    location=location,
                    evidence=evidence,
                    tags=tags,
                    metadata={
                        "tool": tool_name,
                        "rule_id": rule_id,
                        "sarif_level": level,
                        "uri": uri,
                    },
                )
