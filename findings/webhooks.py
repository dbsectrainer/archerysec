"""HMAC-signed outbound webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json

from django.conf import settings
from django.db import transaction

from findings.audit import emit_audit
from findings.models import WebhookDelivery, WebhookEndpoint


def signature_for(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(
        secret.encode("utf-8"), body, hashlib.sha256
    ).hexdigest()


def emit_webhook_event(*, organization, event: str, payload: dict, actor=None):
    """Create a delivery per interested endpoint and enqueue it.

    Delivery rows are created even when the broker/network is unavailable so
    that operators can inspect failures.
    """
    if not getattr(settings, "FINDINGS_WEBHOOKS_ENABLED", True):
        return []

    endpoints = [
        endpoint
        for endpoint in WebhookEndpoint.objects.for_organization(organization).filter(
            is_active=True
        )
        if not endpoint.events or event in endpoint.events
    ]
    if not endpoints:
        return []

    body = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    deliveries = []
    for endpoint in endpoints:
        delivery = WebhookDelivery.objects.create(
            organization=organization,
            endpoint=endpoint,
            event=event,
            payload=payload,
            status="pending",
        )
        deliveries.append(delivery)
        emit_audit(
            organization=organization,
            actor=actor,
            action="webhook.queued",
            object_type="webhook_delivery",
            object_id=delivery.id,
            metadata={"event": event, "endpoint": str(endpoint.public_id)},
        )

        def enqueue(delivery_id=delivery.id):
            from findings.tasks import deliver_webhook

            deliver_webhook.delay(delivery_id)

        transaction.on_commit(enqueue)
    return deliveries
