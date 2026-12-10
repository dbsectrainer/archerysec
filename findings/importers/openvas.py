"""OpenVAS/GMP XML report importer."""

from __future__ import annotations

import re

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_xml)
from findings.severity import normalize_severity

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


class OpenvasImporter(Importer):
    name = "openvas"
    display_name = "OpenVAS / Greenbone"
    version = "1.0"
    file_types = (".xml",)
    scanner = "openvas"
    documentation_url = "https://greenbone.github.io/docs/"

    def parse(self, payload, context: ImportContext):
        root = load_xml(payload)
        for result in root.iter("result"):
            name = result.findtext("name") or "OpenVAS finding"
            host = result.findtext("host") or ""
            port = result.findtext("port") or ""
            nvt = result.find("nvt")
            oid = nvt.get("oid") if nvt is not None else ""
            cve_text = (nvt.findtext("cve") if nvt is not None else "") or ""
            cves = sorted(set(_CVE_RE.findall(cve_text)))
            tags = {}
            if nvt is not None:
                for tag in (nvt.findtext("tags") or "").split("|"):
                    if "=" in tag:
                        key, value = tag.split("=", 1)
                        tags[key.strip().lower()] = value.strip()
            location = f"{host}:{port}" if port else host
            yield FindingDTO(
                title=name,
                description=result.findtext("description") or tags.get("summary", ""),
                remediation=tags.get("solution", ""),
                severity=normalize_severity(result.findtext("severity")),
                rule_id=oid,
                cve=", ".join(cves),
                cwe=tags.get("cwe", ""),
                location=location,
                evidence=result.findtext("description") or "",
                tags=["openvas", tags.get("family", "")],
                metadata={"host": host, "port": port, "threat": result.findtext("threat")},
            )
