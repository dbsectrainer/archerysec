"""Shared upload-size enforcement for report uploads."""

from django.conf import settings


class UploadTooLarge(ValueError):
    """Raised when an uploaded report exceeds ARCHERYSEC_MAX_UPLOAD_SIZE."""


def max_upload_size():
    return int(getattr(settings, "ARCHERYSEC_MAX_UPLOAD_SIZE", 52428800))


def enforce_upload_size(size):
    """Raise ``UploadTooLarge`` if ``size`` (bytes) is above the limit."""
    limit = max_upload_size()
    if size is not None and size > limit:
        raise UploadTooLarge(
            f"upload of {size} bytes exceeds the {limit} byte limit"
        )
