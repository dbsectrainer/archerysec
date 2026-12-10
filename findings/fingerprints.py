"""Stable, scanner-agnostic fingerprints for deduplication."""

from __future__ import annotations

import hashlib
import re

_WHITESPACE = re.compile(r"\s+")


def normalize(value) -> str:
    if value is None:
        return ""
    return _WHITESPACE.sub(" ", str(value)).strip().lower()


def compute_finding_fingerprint(
    *,
    organization_id,
    asset_identifier,
    rule_id="",
    cve="",
    title="",
    location="",
) -> str:
    """Return a 64-character fingerprint.

    The scanner name is intentionally excluded so that the same issue reported
    by two scanners (for example a SARIF upload and a native tool) collapses
    into one finding. The asset identifier and organization are included to
    prevent cross-tenant or cross-asset collisions.
    """
    parts = [
        "findings-v1",
        str(organization_id),
        normalize(asset_identifier),
        normalize(rule_id),
        normalize(cve),
        normalize(title),
        normalize(location),
    ]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def compute_occurrence_fingerprint(finding_fingerprint, location="", evidence=""):
    digest = hashlib.sha256(
        "\x1f".join(
            [
                finding_fingerprint,
                normalize(location),
                hashlib.sha256(str(evidence or "").encode("utf-8")).hexdigest(),
            ]
        ).encode("utf-8")
    ).hexdigest()
    return digest
