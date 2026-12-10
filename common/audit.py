"""Request-aware audit helper for administrative changes."""

from common.scan_targets import _client_ip
from findings.audit import emit_audit


def audit_request(request, action, object_type="", object_id="", metadata=None):
    """Record an audit event for the authenticated caller's organization."""
    user = request.user
    return emit_audit(
        organization=user.organization,
        actor=user,
        action=action,
        object_type=object_type,
        object_id=object_id,
        metadata=metadata or {},
        ip_address=_client_ip(request),
    )
