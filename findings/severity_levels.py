"""Canonical severity levels.

Kept in its own module (no model imports) so importers can use it without
Django's app registry being loaded.
"""

from django.db import models


class Severity(models.TextChoices):
    CRITICAL = "critical", "Critical"
    HIGH = "high", "High"
    MEDIUM = "medium", "Medium"
    LOW = "low", "Low"
    INFO = "info", "Info"
    UNKNOWN = "unknown", "Unknown"
