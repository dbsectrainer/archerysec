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
