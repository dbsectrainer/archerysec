"""API v2 URL configuration."""

from django.urls import path
from rest_framework.routers import DefaultRouter

from findings import api

router = DefaultRouter()
router.register("assets", api.AssetViewSet, basename="asset")
router.register("engagements", api.EngagementViewSet, basename="engagement")
router.register("scans", api.ScanViewSet, basename="scan")
router.register("findings", api.FindingViewSet, basename="finding")
router.register("import-jobs", api.ImportJobViewSet, basename="import-job")
router.register("audit-events", api.AuditEventViewSet, basename="audit-event")
router.register("webhooks", api.WebhookEndpointViewSet, basename="webhook")
router.register("saved-filters", api.SavedFilterViewSet, basename="saved-filter")

urlpatterns = [
    path("import/", api.ImportReportView.as_view(), name="import-report"),
    path("importers/", api.ImporterListView.as_view(), name="importer-list"),
] + router.urls
