"""Nmap XML importer (NSE vulners output)."""

from __future__ import annotations

import re

from findings.importers.base import (FindingDTO, ImportContext, Importer,
                                     load_xml)
from findings.severity import normalize_severity

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_CVSS_RE = re.compile(r"(\d{1,2}\.\d)")


class NmapImporter(Importer):
    name = "nmap"
    display_name = "Nmap"
    version = "1.0"
    file_types = (".xml",)
    scanner = "nmap"
    documentation_url = "https://nmap.org/book/nse.html"

    def parse(self, payload, context: ImportContext):
        root = load_xml(payload)
        for host in root.iter("host"):
            address = ""
            for addr in host.findall("address"):
                if addr.get("addrtype") in ("ipv4", "ipv6"):
                    address = addr.get("addr") or ""
                    break
            for port in host.iter("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                portid = port.get("portid") or ""
                protocol = port.get("protocol") or ""
                service = port.find("service")
                service_name = service.get("name") if service is not None else ""
                location = f"{address}:{portid}" if portid else address
                for script in port.findall("script"):
                    output = script.get("output") or ""
                    if script.get("id") != "vulners" and "CVE-" not in output:
                        continue
                    seen = set()
                    for line in output.splitlines():
                        match = _CVE_RE.search(line)
                        if not match:
                            continue
                        cve = match.group(0).upper()
                        if cve in seen:
                            continue
                        seen.add(cve)
                        score_match = _CVSS_RE.search(line.split("/cve/", 1)[0])
                        score = float(score_match.group(1)) if score_match else None
                        yield FindingDTO(
                            title=f"{cve} exposed on {location}",
                            description=line.strip(),
                            remediation="Patch or upgrade the exposed service.",
                            severity=normalize_severity(score) if score else "high",
                            cvss_score=score,
                            rule_id=cve,
                            cve=cve,
                            location=location,
                            evidence=output[:4000],
                            tags=["nmap", "network", protocol],
                            metadata={"service": service_name, "port": portid},
                        )
