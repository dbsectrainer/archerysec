"""Explicit organization-scoped query helpers for the findings app.

Auto-filtering from thread-local state is deliberately avoided: background
workers, management commands, and migrations need predictable behaviour. Every
tenant-facing query must call ``for_organization`` (or the model's
``for_organization`` manager method).
"""

from django.db import models


class OrganizationScopedQuerySet(models.QuerySet):
    def for_organization(self, organization):
        if organization is None:
            return self.none()
        organization_id = getattr(organization, "pk", organization)
        return self.filter(organization_id=organization_id)


class OrganizationScopedManager(models.Manager.from_queryset(OrganizationScopedQuerySet)):
    def for_organization(self, organization):
        return self.get_queryset().for_organization(organization)
