"""Celery application for ArcherySec.

Workers handle e-mail, scheduled scans and (from Phase 2) imports and report
processing. Beat uses the database scheduler so scan schedules survive
restarts and can be managed per organization.
"""

import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "archerysecurity.settings.base")

app = Celery("archerysec")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()
