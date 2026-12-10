"""Scanner target policy enforcement with audit events."""

from __future__ import annotations

from common.validation import UnsafeTarget, validate_scan_target
from findings.audit import emit_audit


def _client_ip(request):
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")


def validate_targets(targets, *, request, scanner):
    """Validate every target and emit launch/blocked audit events."""
    cleaned = [str(target).strip() for target in targets if str(target).strip()]
    for target in cleaned:
        try:
            validate_scan_target(target)
        except UnsafeTarget as exc:
            emit_audit(
                organization=request.user.organization,
                actor=request.user,
                action="scan.blocked",
                object_type="scan_target",
                object_id=target,
                metadata={"scanner": scanner, "reason": str(exc)},
                ip_address=_client_ip(request),
            )
            raise
    emit_audit(
        organization=request.user.organization,
        actor=request.user,
        action="scan.launched",
        object_type="scan",
        object_id=",".join(cleaned)[:128],
        metadata={"scanner": scanner, "targets": cleaned},
        ip_address=_client_ip(request),
    )
