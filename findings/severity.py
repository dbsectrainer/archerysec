"""Severity normalization to the canonical six-level model."""

from __future__ import annotations

from findings.severity_levels import Severity

_ALIASES = {
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "blocker": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "serious": Severity.HIGH,
    "major": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "warn": Severity.MEDIUM,
    "low": Severity.LOW,
    "negligible": Severity.LOW,
    "minor": Severity.LOW,
    "note": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "information": Severity.INFO,
    "none": Severity.INFO,
    "unknown": Severity.UNKNOWN,
    "": Severity.UNKNOWN,
}


def normalize_severity(value) -> str:
    if value is None:
        return Severity.UNKNOWN
    key = str(value).strip().lower()
    if key in _ALIASES:
        return _ALIASES[key]
    try:
        numeric = float(key)
    except ValueError:
        return Severity.UNKNOWN
    if numeric >= 9.0:
        return Severity.CRITICAL
    if numeric >= 7.0:
        return Severity.HIGH
    if numeric >= 4.0:
        return Severity.MEDIUM
    if numeric > 0:
        return Severity.LOW
    return Severity.INFO


SEVERITY_ORDER = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNKNOWN: 0,
}
