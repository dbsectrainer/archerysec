"""npm audit JSON importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class NpmAuditImporter(Importer):
    name = "npm_audit"
    display_name = "npm audit"
    version = "1.0"
    file_types = (".json",)
    scanner = "npm-audit"
    documentation_url = "https://docs.npmjs.com/cli/commands/npm-audit"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        vulnerabilities = nested(data, "vulnerabilities", default=None)
        if isinstance(vulnerabilities, dict):
            for name, vuln in vulnerabilities.items():
                for via in vuln.get("via") or []:
                    if isinstance(via, dict):
                        title = via.get("title") or via.get("name") or name
                        url = via.get("url") or ""
                        cwe = via.get("cwe") or []
                        if isinstance(cwe, str):
                            cwe = [cwe]
                        cvss = nested(via, "cvss", "score")
                    else:
                        title = str(via)
                        url = ""
                        cwe = []
                        cvss = None
                    fix = vuln.get("fixAvailable")
                    yield FindingDTO(
                        title=title,
                        description=f"Vulnerable npm dependency: {name} ({vuln.get('range', '')})",
                        remediation=(
                            "Upgrade the dependency to a fixed version."
                            if fix else "No automatic fix is available; review the dependency."
                        ),
                        severity=normalize_severity(vuln.get("severity")),
                        cvss_score=cvss,
                        rule_id=name,
                        cwe=", ".join(f"CWE-{item}" for item in cwe),
                        location=name,
                        evidence=url,
                        tags=["npm", "dependency"],
                        metadata={"range": vuln.get("range"), "fixAvailable": fix},
                    )
                if not (vuln.get("via") or []):
                    yield FindingDTO(
                        title=f"Vulnerable npm dependency: {name}",
                        severity=normalize_severity(vuln.get("severity")),
                        rule_id=name,
                        location=name,
                        tags=["npm", "dependency"],
                    )
            return

        for advisory in nested(data, "advisories", default={}) or {}:
            adv = (data.get("advisories") or {}).get(advisory, {})
            yield FindingDTO(
                title=adv.get("title") or adv.get("module_name") or "npm advisory",
                description=adv.get("overview") or "",
                remediation=adv.get("recommendation") or "",
                severity=normalize_severity(adv.get("severity")),
                rule_id=str(adv.get("id") or ""),
                cve=", ".join(adv.get("cves") or []),
                cwe=", ".join(adv.get("cwe") or []),
                location=adv.get("module_name") or "",
                evidence=adv.get("url") or "",
                tags=["npm", "advisory"],
            )
