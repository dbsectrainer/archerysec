# -*- coding: utf-8 -*-
"""Test settings backed by PostgreSQL 16 (used by CI)."""

import os

from .test import *  # noqa: E402,F401,F403

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.getenv("DB_NAME", "archerysec"),
        "USER": os.getenv("DB_USER", "archerysec"),
        "PASSWORD": os.getenv("DB_PASSWORD", "archerysec"),
        "HOST": os.getenv("DB_HOST", "127.0.0.1"),
        "PORT": int(os.getenv("DB_PORT", "5432")),
    }
}
