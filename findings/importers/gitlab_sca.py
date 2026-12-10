"""GitLab Dependency Scanning report importer."""

from __future__ import annotations

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_json, nested)
from findings.severity import normalize_severity


class GitlabDependencyScanningImporter(Importer):
    name = "gitlab_dependency_scanning"
    display_name = "GitLab Dependency Scanning"
    version = "1.0"
    file_types = (".json",)
    scanner = "gitlab-sca"
    documentation_url = "https://docs.gitlab.com/ee/user/application_security/dependency_scanning/"

    def parse(self, payload, context: ImportContext):
        data = load_json(payload)
        flat = nested(data, "vulnerabilities", default=None)
        if flat:
            for vuln in flat:
                identifiers = vuln.get("identifiers") or []
                cves, cwes = [], []
                for identifier in identifiers:
                    kind = str(identifier.get("type", "")).lower()
                    value = identifier.get("value") or identifier.get("name") or ""
                    if kind == "cve":
                        cves.append(value)
                    elif kind == "cwe":
                        cwes.append(value)
                location_info = vuln.get("location") or {}
                file_path = location_info.get("file") or ""
                dependency = location_info.get("dependency") or {}
                package_info = dependency.get("package") or {}
                package = package_info.get("name") or ""
                version = dependency.get("version") or ""
                location = f"{file_path}:{package}@{version}" if file_path else package
                yield FindingDTO(
                    title=vuln.get("name") or vuln.get("message") or package,
                    description=vuln.get("description") or vuln.get("message") or "",
                    remediation=vuln.get("solution") or "Upgrade the dependency.",
                    severity=normalize_severity(vuln.get("severity")),
                    rule_id=vuln.get("cve") or package,
                    cve=", ".join(cves),
                    cwe=", ".join(cwes),
                    location=location,
                    evidence=vuln.get("message") or "",
                    tags=["gitlab", "dependency"],
                    metadata={"package": package, "version": version},
                )
            return
        for dependency_file in nested(data, "dependency_files", default=[]) or []:
            path = dependency_file.get("path") or ""
            for dependency in dependency_file.get("dependencies") or []:
                package = dependency.get("name") or ""
                version = dependency.get("version") or ""
                for vuln in dependency.get("vulnerabilities") or []:
                    yield FindingDTO(
                        title=vuln.get("name") or vuln.get("cve") or package,
                        description=vuln.get("description") or "",
                        remediation=vuln.get("solution") or "Upgrade the dependency.",
                        severity=normalize_severity(vuln.get("severity")),
                        rule_id=vuln.get("id") or vuln.get("cve") or package,
                        cve=vuln.get("cve") or "",
                        location=f"{path}:{package}@{version}" if path else package,
                        evidence=vuln.get("url") or "",
                        tags=["gitlab", "dependency"],
                        metadata={"package": package, "version": version},
                    )
