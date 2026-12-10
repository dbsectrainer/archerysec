"""GitLab SAST report importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class GitlabSastImporter(Importer):
    name = "gitlab_sast"
    display_name = "GitLab SAST"
    version = "1.0"
    file_types = (".json",)
    scanner = "gitlab-sast"
    documentation_url = "https://docs.gitlab.com/ee/user/application_security/sast/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        for vuln in nested(data, "vulnerabilities", default=[]) or []:
            identifiers = vuln.get("identifiers") or []
            cves, cwes, rule_id = [], [], ""
            for identifier in identifiers:
                kind = str(identifier.get("type", "")).lower()
                value = identifier.get("value") or identifier.get("name") or ""
                if kind == "cve":
                    cves.append(value)
                elif kind == "cwe":
                    cwes.append(value)
                elif not rule_id:
                    rule_id = value
            location_info = vuln.get("location") or {}
            path = location_info.get("file") or ""
            line = location_info.get("start_line")
            location = f"{path}:{line}" if path and line else path
            yield FindingDTO(
                title=vuln.get("name") or vuln.get("message") or "GitLab SAST finding",
                description=vuln.get("description") or vuln.get("message") or "",
                remediation=vuln.get("solution") or "",
                severity=normalize_severity(vuln.get("severity")),
                rule_id=rule_id,
                cve=", ".join(cves),
                cwe=", ".join(cwes),
                location=location,
                evidence=vuln.get("evidence") or "",
                tags=["gitlab", "sast"],
                metadata={"scanner": nested(vuln, "scanner", "name", default="")},
            )
