# -*- coding: utf-8 -*-
"""Test settings.

Fast, deterministic and offline: SQLite in memory, no network e-mail, no
debug toolbar, no HTTPS redirect. The same module is used by CI and local
developers so that a passing local run and a passing PR run mean the same
thing.
"""

import os

# Declare the mandatory environment before base settings enforce it.
os.environ.setdefault("DJANGO_DEBUG", "0")
os.environ.setdefault("DJANGO_SECRET_KEY", "test-only-secret-key-not-for-production")
os.environ.setdefault("DJANGO_ALLOWED_HOSTS", "testserver,localhost,127.0.0.1")

from .base import *  # noqa: E402,F401,F403

DEBUG = False

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.environ.get("DJANGO_TEST_DATABASE", ":memory:"),
    }
}

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.MD5PasswordHasher",
]

EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"

# Tests exercise plain HTTP and must not inherit production transport rules.
SECURE_SSL_REDIRECT = False
SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
SECURE_HSTS_SECONDS = 0
FINDINGS_WEBHOOKS_ENABLED = False
ARCHERYSEC_SECRETS_KEY = "6J0m0n3vJbq3lT2b7p1v5n9xQ4w8r6y0u2i4o6p8a0s="
REST_FRAMEWORK = {
    **REST_FRAMEWORK,
    "DEFAULT_THROTTLE_RATES": {
        "v1": "100000/hour",
        "v2": "100000/hour",
        "auth": "100000/hour",
    },
}

# Keep test runs quiet and self-contained.
LOGGING = {
    "version": 1,
    "disable_existing_loggers": True,
    "handlers": {"null": {"class": "logging.NullHandler"}},
    "root": {"handlers": ["null"], "level": "CRITICAL"},
}

# Temporary media root so upload tests never write into the repository.
MEDIA_ROOT = os.environ.get(
    "DJANGO_TEST_MEDIA_ROOT", os.path.join(BASE_DIR, ".test-media")
)
