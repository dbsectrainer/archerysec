"""Celery tasks for ArcherySec.

The scheduled-scan tasks deliberately reuse the legacy launch functions. A
small ``WorkerRequest`` object provides the ``request.user`` contract those
functions rely on without pretending that a worker has an HTTP request.
"""

from __future__ import annotations

import logging
import re
import uuid

from celery import shared_task
from django.utils import timezone

logger = logging.getLogger(__name__)


class WorkerRequest:
    """Minimal request-shaped object for background scan launchers."""

    def __init__(self, user):
        self.user = user
        self.path = "/worker"
        self.method = "POST"
        self.META = {}
        self.data = {}
        self.POST = {}
        self.GET = {}
        self.FILES = {}


def _schedule_owner(schedule):
    """Return an active user to act as the scan owner."""
    owner = schedule.created_by
    if owner is not None and owner.is_active:
        return owner
    from user_management.models import UserProfile

    return (
        UserProfile.objects.filter(
            organization=schedule.organization, is_active=True
        )
        .order_by("id")
        .first()
    )


def _target_blocked(target, request, scanner):
    """Apply the SSRF target policy; return a result dict if blocked, else None.

    Scheduled scans bypass the web views, so they must pass the same guard
    (and emit the same audit events) as interactive launches.
    """
    from common.scan_targets import validate_targets
    from common.validation import UnsafeTarget

    targets = [t for t in re.split(r"[,\s]+", target or "") if t]
    try:
        validate_targets(targets or [""], request=request, scanner=scanner)
    except UnsafeTarget as exc:
        logger.warning("Scheduled %s scan blocked by target policy: %s", scanner, exc)
        return {"status": "blocked", "scanner": scanner, "reason": str(exc)}
    return None


@shared_task(bind=True, max_retries=2, default_retry_delay=300)
def run_web_scheduled_scan(self, schedule_id):
    """Run one user-defined web scan schedule."""
    from projects.models import ProjectDb
    from webscanners.models import task_schedule_db

    try:
        schedule = task_schedule_db.objects.select_related(
            "organization", "project", "created_by"
        ).get(pk=schedule_id, is_active=True)
    except task_schedule_db.DoesNotExist:
        logger.warning("Web scan schedule %s no longer exists", schedule_id)
        return {"status": "missing", "schedule_id": schedule_id}

    if schedule.project is None or schedule.project.organization_id != schedule.organization_id:
        logger.warning(
            "Web scan schedule %s has no project in its organization", schedule_id
        )
        return {"status": "invalid-project", "schedule_id": schedule_id}

    user = _schedule_owner(schedule)
    if user is None:
        logger.warning("Web scan schedule %s has no active owner", schedule_id)
        return {"status": "no-owner", "schedule_id": schedule_id}

    request = WorkerRequest(user)
    scan_id = uuid.uuid4()
    scanner = (schedule.scanner or "").strip()
    blocked = _target_blocked(schedule.target, request, scanner)
    if blocked is not None:
        return blocked

    if scanner == "zap_scan":
        from webscanners.zapscanner.views import launch_zap_scan

        launch_zap_scan(
            target_url=schedule.target,
            project_id=schedule.project_id,
            rescan_id=None,
            rescan="No",
            scan_id=scan_id,
            user=user,
            request=request,
        )
    elif scanner == "burp_scan":
        from webscanners.burpscanner.views import launch_burp_scan

        launch_burp_scan(schedule.project_id, schedule.target, scan_id, user)
    else:
        logger.warning("Unsupported scheduled web scanner %r", scanner)
        return {"status": "unsupported-scanner", "scanner": scanner}

    logger.info(
        "Scheduled web scan %s completed for schedule %s", scan_id, schedule_id
    )
    return {
        "status": "ok",
        "schedule_id": schedule_id,
        "scan_id": str(scan_id),
        "scanner": scanner,
        "completed_at": timezone.now().isoformat(),
    }


@shared_task(bind=True, max_retries=2, default_retry_delay=300)
def run_network_scheduled_scan(self, schedule_id):
    """Run one user-defined OpenVAS schedule."""
    from networkscanners.models import TaskScheduleDb
    from projects.models import ProjectDb

    try:
        schedule = TaskScheduleDb.objects.select_related(
            "organization", "created_by"
        ).get(pk=schedule_id, is_active=True)
    except TaskScheduleDb.DoesNotExist:
        logger.warning("Network scan schedule %s no longer exists", schedule_id)
        return {"status": "missing", "schedule_id": schedule_id}

    project = ProjectDb.objects.filter(
        uu_id=schedule.project_id, organization=schedule.organization
    ).first()
    if project is None:
        logger.warning("Network scan schedule %s has no project", schedule_id)
        return {"status": "invalid-project", "schedule_id": schedule_id}

    user = _schedule_owner(schedule)
    if user is None:
        return {"status": "no-owner", "schedule_id": schedule_id}

    scanner = (schedule.scanner or "").strip()
    if scanner != "open_vas":
        logger.warning("Unsupported scheduled network scanner %r", scanner)
        return {"status": "unsupported-scanner", "scanner": scanner}

    from networkscanners.views import openvas_scanner

    request = WorkerRequest(user)
    blocked = _target_blocked(schedule.target, request, scanner)
    if blocked is not None:
        return blocked

    openvas_scanner(
        scan_ip=schedule.target,
        project_id=project.id,
        sel_profile="",
        user=user,
        request=request,
    )
    return {
        "status": "ok",
        "schedule_id": schedule_id,
        "scanner": scanner,
        "completed_at": timezone.now().isoformat(),
    }
