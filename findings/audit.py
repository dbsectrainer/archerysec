"""Audit-event helpers."""

from __future__ import annotations

from findings.models import AuditEvent


def emit_audit(
    *,
    organization,
    action,
    actor=None,
    object_type="",
    object_id="",
    metadata=None,
    ip_address=None,
):
    return AuditEvent.objects.create(
        organization=organization,
        action=action,
        actor=actor if getattr(actor, "is_authenticated", True) else None,
        object_type=object_type,
        object_id=str(object_id or ""),
        metadata=metadata or {},
        ip_address=ip_address,
    )
