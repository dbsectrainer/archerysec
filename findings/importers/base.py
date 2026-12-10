"""Importer SDK v2: pure, declarative parsers.

Importers must not import Django models or receive ``request`` objects. They
turn bytes into :class:`FindingDTO` objects; persistence is handled by
``findings.services``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Iterable

import defusedxml.ElementTree as ET


class ImporterError(ValueError):
    """Raised when a payload cannot be parsed by an importer."""


@dataclass(frozen=True)
class ImportContext:
    organization_id: int | str
    scanner: str
    asset_identifier: str
    asset_name: str = ""
    asset_type: str = "other"
    engagement_id: int | None = None
    source_name: str = ""
    metadata: dict = field(default_factory=dict)


@dataclass
class FindingDTO:
    title: str
    severity: str = "unknown"
    description: str = ""
    remediation: str = ""
    rule_id: str = ""
    cve: str = ""
    cwe: str = ""
    cvss_score: float | None = None
    location: str = ""
    evidence: str = ""
    tags: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)


class Importer:
    """Base class for declarative importers.

    Subclasses set the metadata attributes and implement ``parse``. The class
    is stateless: a single instance may be used by concurrent imports.
    """

    name: str = ""
    display_name: str = ""
    version: str = "1.0"
    file_types: tuple[str, ...] = (".json",)
    supported_severities: tuple[str, ...] = (
        "critical",
        "high",
        "medium",
        "low",
        "info",
        "unknown",
    )
    documentation_url: str = ""
    scanner: str = ""

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if cls.__module__.startswith("findings.importers.") and cls.name:
            return

    def parse(self, payload: bytes | str, context: ImportContext) -> Iterable[FindingDTO]:
        raise NotImplementedError

    @classmethod
    def metadata(cls) -> dict:
        return {
            "name": cls.name,
            "display_name": cls.display_name,
            "version": cls.version,
            "file_types": list(cls.file_types),
            "supported_severities": list(cls.supported_severities),
            "documentation_url": cls.documentation_url,
            "scanner": cls.scanner,
        }


def decode(payload: bytes | str) -> str:
    if isinstance(payload, bytes):
        try:
            return payload.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ImporterError("payload is not valid UTF-8") from exc
    return payload


def load_json(payload: bytes | str):
    try:
        return json.loads(decode(payload))
    except json.JSONDecodeError as exc:
        raise ImporterError(f"invalid JSON: {exc}") from exc


def load_xml(payload: bytes | str):
    data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ImporterError(f"invalid XML: {exc}") from exc


def load_json_lines(payload: bytes | str):
    rows = []
    for line in decode(payload).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ImporterError(f"invalid JSON line: {exc}") from exc
    return rows


def nested(data, *keys, default=None):
    current = data
    for key in keys:
        if isinstance(current, dict):
            current = current.get(key)
        elif isinstance(current, list) and isinstance(key, int):
            try:
                current = current[key]
            except IndexError:
                return default
        else:
            return default
        if current is None:
            return default
    return current
