"""Shared DRF throttle classes."""

from rest_framework.throttling import SimpleRateThrottle


class AuthRateThrottle(SimpleRateThrottle):
    """Rate limit authentication and account-recovery endpoints."""

    scope = "auth"

    def get_cache_key(self, request, view):
        if request.user and request.user.is_authenticated:
            ident = request.user.pk
        else:
            ident = self.get_ident(request)
        return self.cache_format % {"scope": self.scope, "ident": ident}


class V1RateThrottle(SimpleRateThrottle):
    """Default throttle for v1 API and legacy views.

    Keyed per authenticated user, or per client address for anonymous callers.
    Views that declare their own ``throttle_classes`` (v2, auth) are unaffected.
    """

    scope = "v1"

    def get_cache_key(self, request, view):
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            ident = f"user_{user.pk}"
        else:
            ident = f"ip_{request.META.get('REMOTE_ADDR', 'unknown')}"
        return self.cache_format % {"scope": self.scope, "ident": ident}
