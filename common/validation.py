"""Target validation for scanner launch requests (SSRF / abuse guard)."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from django.conf import settings

METADATA_HOSTNAMES = {
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "169.254.169.254",
    "fd00:ec2::254",
}
METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
}


class UnsafeTarget(ValueError):
    """Raised when a scan target is not permitted by the deployment policy."""


def _host_from_target(target: str) -> str:
    value = (target or "").strip()
    if not value:
        raise UnsafeTarget("target is empty")
    if "://" in value:
        parsed = urlsplit(value)
    else:
        parsed = urlsplit("//" + value)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise UnsafeTarget(f"could not determine host from target {value!r}")
    return host


def _allowlist():
    return [entry.strip().lower() for entry in getattr(settings, "ARCHERYSEC_TARGET_ALLOWLIST", []) if entry.strip()]


def _allowlisted(host: str, target: str) -> bool:
    entries = _allowlist()
    if not entries:
        return False
    lowered_target = (target or "").strip().lower()
    for entry in entries:
        if entry in {host, lowered_target}:
            return True
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        try:
            if ipaddress.ip_address(host) in network:
                return True
        except ValueError:
            continue
    return False


def _is_blocked_ip(ip: ipaddress._BaseAddress) -> bool:
    if ip in METADATA_IPS:
        return True
    return any(
        (
            ip.is_private,
            ip.is_loopback,
            ip.is_link_local,
            ip.is_multicast,
            ip.is_reserved,
            ip.is_unspecified,
        )
    )


def validate_scan_target(target: str) -> str:
    """Validate one scanner target and return the normalized host.

    Checks, in order:

    1. If ``ARCHERYSEC_TARGET_ALLOWLIST`` is configured, the target host/IP
       must match an entry (exact hostname or CIDR).
    2. Cloud metadata addresses are always rejected.
    3. Loopback/private/link-local/reserved addresses are rejected unless
       ``ARCHERYSEC_ALLOW_PRIVATE_TARGETS`` is enabled.
    4. A hostname is resolved; if any resolved address is blocked, the target
       is rejected. Unresolvable hostnames are left to the scanner.
    """
    host = _host_from_target(target)
    if host in METADATA_HOSTNAMES:
        raise UnsafeTarget("cloud metadata endpoints are not valid scan targets")

    if _allowlist() and not _allowlisted(host, target):
        raise UnsafeTarget("target is not in ARCHERYSEC_TARGET_ALLOWLIST")

    if _allowlisted(host, target):
        return host

    allow_private = bool(getattr(settings, "ARCHERYSEC_ALLOW_PRIVATE_TARGETS", False))
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None

    if address is not None:
        if address in METADATA_IPS:
            raise UnsafeTarget("cloud metadata endpoints are not valid scan targets")
        if _is_blocked_ip(address) and not allow_private:
            raise UnsafeTarget(
                "private, loopback, link-local, and reserved targets are disabled; "
                "set ARCHERYSEC_ALLOW_PRIVATE_TARGETS=1 or add an allowlist entry"
            )
        return host

    try:
        resolved = {
            info[4][0]
            for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        }
    except OSError:
        return host

    for raw in resolved:
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if address in METADATA_IPS:
            raise UnsafeTarget("target resolves to a cloud metadata address")
        if _is_blocked_ip(address) and not allow_private:
            raise UnsafeTarget(
                "target resolves to a private/loopback/reserved address; "
                "set ARCHERYSEC_ALLOW_PRIVATE_TARGETS=1 or add an allowlist entry"
            )
    return host


def validate_outbound_url(url: str) -> str:
    """Validate a tenant-supplied outbound URL (e.g. a webhook receiver).

    Unlike scan targets, this ignores ``ARCHERYSEC_TARGET_ALLOWLIST`` and only
    applies the SSRF rules: http(s) only, no cloud metadata addresses, and no
    private/loopback/link-local/reserved addresses (including after DNS
    resolution) unless ``ARCHERYSEC_ALLOW_PRIVATE_TARGETS`` is enabled.
    """
    value = (url or "").strip()
    if urlsplit(value).scheme.lower() not in {"http", "https"}:
        raise UnsafeTarget("URL must use http or https")
    host = _host_from_target(value)
    if host in METADATA_HOSTNAMES:
        raise UnsafeTarget("cloud metadata endpoints are not valid URLs")

    allow_private = bool(getattr(settings, "ARCHERYSEC_ALLOW_PRIVATE_TARGETS", False))
    try:
        candidates = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            candidates = [
                ipaddress.ip_address(info[4][0])
                for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            ]
        except OSError:
            return host

    for address in candidates:
        if address in METADATA_IPS:
            raise UnsafeTarget("URL resolves to a cloud metadata address")
        if _is_blocked_ip(address) and not allow_private:
            raise UnsafeTarget(
                "URL resolves to a private/loopback/reserved address; "
                "set ARCHERYSEC_ALLOW_PRIVATE_TARGETS=1 to allow"
            )
    return host
