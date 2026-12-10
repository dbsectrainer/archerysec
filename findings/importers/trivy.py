"""Trivy JSON importer (vulnerabilities and misconfigurations)."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class TrivyImporter(Importer):
    name = "trivy"
    display_name = "Trivy"
    version = "1.0"
    file_types = (".json",)
    scanner = "trivy"
    documentation_url = "https://trivy.dev/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        results = data if isinstance(data, list) else nested(data, "Results", default=[])
        for result in results or []:
            target = result.get("Target") or result.get("Class") or ""
            for vuln in result.get("Vulnerabilities") or []:
                cvss = None
                for source in ("nvd", "redhat", "ghsa"):
                    score = nested(vuln, "CVSS", source, "V3Score")
                    if score is None:
                        score = nested(vuln, "CVSS", source, "V2Score")
                    if score is not None:
                        cvss = score
                        break
                package = vuln.get("PkgName") or ""
                yield FindingDTO(
                    title=vuln.get("Title") or vuln.get("VulnerabilityID") or "Trivy vulnerability",
                    description=vuln.get("Description") or "",
                    remediation=(
                        f"Upgrade {package} from {vuln.get('InstalledVersion', '?')} "
                        f"to {vuln.get('FixedVersion', 'a fixed version')}"
                        if package else ""
                    ),
                    severity=normalize_severity(vuln.get("Severity")),
                    cvss_score=cvss,
                    rule_id=vuln.get("VulnerabilityID") or "",
                    cve=vuln.get("VulnerabilityID", "")
                    if str(vuln.get("VulnerabilityID", "")).upper().startswith("CVE-")
                    else "",
                    cwe=", ".join(vuln.get("CweIDs") or []),
                    location=f"{target}:{package}" if package else target,
                    evidence=vuln.get("PrimaryURL") or "",
                    tags=["trivy", vuln.get("Severity", "")],
                    metadata={"target": target, "package": package},
                )
            for misconfig in result.get("Misconfigurations") or []:
                yield FindingDTO(
                    title=misconfig.get("Title") or misconfig.get("ID") or "Trivy misconfiguration",
                    description=misconfig.get("Description") or misconfig.get("Message") or "",
                    remediation=misconfig.get("Resolution") or "",
                    severity=normalize_severity(misconfig.get("Severity")),
                    rule_id=misconfig.get("ID") or misconfig.get("AVDID") or "",
                    location=target,
                    evidence=misconfig.get("Message") or "",
                    tags=["trivy", "misconfiguration"],
                    metadata={"target": target, "status": misconfig.get("Status")},
                )
