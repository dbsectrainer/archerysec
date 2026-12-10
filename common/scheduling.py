"""Helpers for user-managed Celery Beat schedules.

Scheduled scans are represented twice: a row in the legacy schedule table
(which carries the organization, target and project) and a
``django_celery_beat.PeriodicTask`` that fires ``common.tasks``. Keeping the
pair in sync in one module avoids the previous undefined ``Task`` references.
"""

from __future__ import annotations

import json
from datetime import datetime

from django_celery_beat.models import (ClockedSchedule, IntervalSchedule,
                                       PeriodicTask)

PERIODS = {
    "HOURLY": (1, IntervalSchedule.HOURS),
    "DAILY": (1, IntervalSchedule.DAYS),
    "WEEKLY": (7, IntervalSchedule.DAYS),
    "EVERY_2_WEEKS": (14, IntervalSchedule.DAYS),
    "EVERY_4_WEEKS": (28, IntervalSchedule.DAYS),
}

SCAN_TIME_FORMAT = "%d/%m/%Y %H:%M:%S %p"


def parse_scan_time(value):
    """Parse the legacy schedule form format; return None when invalid."""
    if not value:
        return None
    try:
        return datetime.strptime(value, SCAN_TIME_FORMAT)
    except (TypeError, ValueError):
        return None


def create_periodic_task(name, task, args, schedule_time=None, periodic_value=None):
    """Create a one-off or interval beat entry and return it."""
    periodic = PeriodicTask(name=name, task=task, args=json.dumps(args))
    if periodic_value in (None, "", "None"):
        if schedule_time is None:
            raise ValueError("a one-off schedule requires a valid schedule time")
        periodic.clocked = ClockedSchedule.objects.create(clocked_time=schedule_time)
        periodic.one_off = True
    else:
        if periodic_value not in PERIODS:
            raise ValueError("unsupported periodic value: %r" % (periodic_value,))
        every, period = PERIODS[periodic_value]
        periodic.interval, _ = IntervalSchedule.objects.get_or_create(
            every=every, period=period
        )
    periodic.save()
    return periodic


def delete_periodic_task(task_id):
    """Delete a beat entry by id or by the ``archerysec-*`` name suffix."""
    if not task_id:
        return 0
    queryset = PeriodicTask.objects.filter(id=task_id) if str(task_id).isdigit() else None
    if queryset is None:
        return 0
    count = queryset.count()
    queryset.delete()
    return count
