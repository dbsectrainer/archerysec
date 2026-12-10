"""Celery tasks for findings."""

from __future__ import annotations

import json
import logging

import requests
from celery import shared_task

from common.validation import UnsafeTarget, validate_outbound_url
from findings.models import WebhookDelivery
from findings.webhooks import signature_for

logger = logging.getLogger(__name__)


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def deliver_webhook(self, delivery_id):
    try:
        delivery = WebhookDelivery.objects.select_related("endpoint").get(
            pk=delivery_id
        )
    except WebhookDelivery.DoesNotExist:
        return "missing"

    endpoint = delivery.endpoint
    if not endpoint.is_active:
        delivery.status = "cancelled"
        delivery.save(update_fields=["status"])
        return "cancelled"

    body = json.dumps(delivery.payload, sort_keys=True, default=str).encode("utf-8")
    signature = signature_for(endpoint.secret, body)
    delivery.attempts += 1
    try:
        validate_outbound_url(endpoint.url)
    except UnsafeTarget as exc:
        delivery.status = "failed"
        delivery.save(update_fields=["attempts", "status", "updated_at"])
        logger.warning("webhook %s blocked: %s", delivery_id, exc)
        return "blocked"
    try:
        response = requests.post(
            endpoint.url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-ArcherySec-Event": delivery.event,
                "X-ArcherySec-Signature": signature,
                "X-ArcherySec-Delivery": str(delivery.id),
            },
            timeout=10,
            allow_redirects=False,
        )
        delivery.response_code = response.status_code
        delivery.status = "delivered" if 200 <= response.status_code < 300 else "failed"
        delivery.save(
            update_fields=["attempts", "response_code", "status", "updated_at"]
        )
        if delivery.status == "failed" and self.request.retries < self.max_retries:
            raise self.retry()
        return delivery.status
    except requests.RequestException as exc:
        delivery.status = "failed"
        delivery.save(update_fields=["attempts", "status", "updated_at"])
        logger.warning("webhook %s failed: %s", delivery_id, exc)
        if self.request.retries < self.max_retries:
            raise self.retry(exc=exc)
        return "failed"


@shared_task
def expire_risk_acceptances():
    """Reopen findings whose risk acceptance has expired.

    Runs across all organizations; each reopen is recorded in the finding's
    status history and the audit log.
    """
    from django.utils import timezone

    from findings.models import Finding, FindingStatus
    from findings.services import transition_status

    expired = Finding.objects.filter(
        status=FindingStatus.RISK_ACCEPTED,
        risk_accepted_until__isnull=False,
        risk_accepted_until__lte=timezone.now(),
    )
    reopened = 0
    for finding in expired.iterator():
        transition_status(
            finding,
            FindingStatus.OPEN,
            actor=None,
            note="Risk acceptance expired",
        )
        reopened += 1
    return {"reopened": reopened}
