"""API v2: organization-scoped REST endpoints."""

from __future__ import annotations

from django.db import models
from django.db.models import Count, Q
from django.utils import timezone
from rest_framework import serializers, status, viewsets
from rest_framework.exceptions import ValidationError
from rest_framework.pagination import PageNumberPagination
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.permissions import (SAFE_METHODS, BasePermission,
                                        IsAuthenticated)
from rest_framework.response import Response
from rest_framework.throttling import UserRateThrottle
from rest_framework.views import APIView, exception_handler

from findings.importers.base import ImporterError
from findings.importers.registry import get_importer
from findings.models import (Asset, AuditEvent, Engagement, Finding,
                             FindingStatus, ImportJob, Scan, SavedFilter,
                             WebhookEndpoint)
from findings.serializers import (AssetSerializer, AuditEventSerializer,
                                  EngagementSerializer, FindingDetailSerializer,
                                  FindingListSerializer, FindingTriageSerializer,
                                  ImportJobSerializer, SavedFilterSerializer,
                                  ScanSerializer, WebhookEndpointSerializer)
from findings.services import (add_note, bulk_transition_status, import_report,
                               risk_accept, transition_status)
from user_management import permissions
from user_management.models import UserProfile

SEVERITY_RANK = [
    ("critical", 5),
    ("high", 4),
    ("medium", 3),
    ("low", 2),
    ("info", 1),
    ("unknown", 0),
]


def v2_exception_handler(exc, context):
    response = exception_handler(exc, context)
    if response is None:
        return None
    if isinstance(response.data, dict) and set(response.data) == {"detail"}:
        message = str(response.data["detail"])
        details = None
    else:
        message = "Request failed"
        details = response.data
    response.data = {
        "error": {
            "code": response.status_code,
            "message": message,
            "details": details,
        }
    }
    return response


class V2Pagination(PageNumberPagination):
    page_size = 50
    page_size_query_param = "page_size"
    max_page_size = 200


class OrganizationRateThrottle(UserRateThrottle):
    scope = "v2"

    def get_cache_key(self, request, view):
        user = getattr(request, "user", None)
        organization_id = getattr(user, "organization_id", None)
        if not organization_id:
            return None
        return f"throttle_v2_org_{organization_id}"


class IsTriageRole(BasePermission):
    def has_permission(self, request, view):
        if request.method in SAFE_METHODS:
            return True
        role = getattr(request.user, "role", None)
        return str(role) in {"Admin", "Analyst"}


class OrganizationScopedViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated | permissions.VerifyAPIKey, permissions.HasScope]
    pagination_class = V2Pagination
    throttle_classes = [OrganizationRateThrottle]
    required_scope = None
    lookup_field = "public_id"

    def get_exception_handler(self):
        return v2_exception_handler

    def get_queryset(self):
        return self.queryset.for_organization(self.request.user.organization)

    def perform_create(self, serializer):
        serializer.save(organization=self.request.user.organization)


class ReadOnlyOrganizationViewSet(viewsets.ReadOnlyModelViewSet):
    permission_classes = [IsAuthenticated | permissions.VerifyAPIKey, permissions.HasScope]
    pagination_class = V2Pagination
    throttle_classes = [OrganizationRateThrottle]
    lookup_field = "public_id"

    def get_exception_handler(self):
        return v2_exception_handler

    def get_queryset(self):
        return self.queryset.for_organization(self.request.user.organization)


class AssetViewSet(OrganizationScopedViewSet):
    queryset = Asset.objects.all()
    serializer_class = AssetSerializer

    def get_queryset(self):
        qs = super().get_queryset()
        asset_type = self.request.query_params.get("asset_type")
        if asset_type:
            qs = qs.filter(asset_type=asset_type)
        search = self.request.query_params.get("search")
        if search:
            qs = qs.filter(Q(name__icontains=search) | Q(identifier__icontains=search))
        ordering = self.request.query_params.get("ordering", "name")
        if ordering in {"name", "-name", "criticality", "-criticality", "created_at", "-created_at"}:
            qs = qs.order_by(ordering)
        return qs


class EngagementViewSet(OrganizationScopedViewSet):
    queryset = Engagement.objects.all()
    serializer_class = EngagementSerializer


class ScanViewSet(ReadOnlyOrganizationViewSet):
    queryset = Scan.objects.select_related("asset")
    serializer_class = ScanSerializer

    def get_queryset(self):
        qs = super().get_queryset()
        scanner = self.request.query_params.get("scanner")
        if scanner:
            qs = qs.filter(scanner=scanner)
        scan_status = self.request.query_params.get("status")
        if scan_status:
            qs = qs.filter(status=scan_status)
        return qs


class ImportJobViewSet(ReadOnlyOrganizationViewSet):
    queryset = ImportJob.objects.select_related("scan", "created_by")
    serializer_class = ImportJobSerializer

    def get_queryset(self):
        qs = super().get_queryset()
        job_status = self.request.query_params.get("status")
        if job_status:
            qs = qs.filter(status=job_status)
        return qs


class FindingViewSet(OrganizationScopedViewSet):
    queryset = Finding.objects.all()
    lookup_field = "public_id"
    http_method_names = ["get", "post", "patch", "head", "options"]
    permission_classes = [
        IsAuthenticated | permissions.VerifyAPIKey,
        permissions.HasScope,
        IsTriageRole,
    ]

    def get_serializer_class(self):
        if self.action == "list":
            return FindingListSerializer
        if self.action in {"update", "partial_update"}:
            return FindingTriageSerializer
        return FindingDetailSerializer

    def get_queryset(self):
        qs = (
            Finding.objects.for_organization(self.request.user.organization)
            .select_related("asset", "assignee")
            .prefetch_related("occurrences", "status_history", "notes")
            .annotate(occurrence_count=Count("occurrences", distinct=True))
        )
        params = self.request.query_params
        if params.get("severity"):
            qs = qs.filter(severity=params["severity"])
        if params.get("status"):
            qs = qs.filter(status=params["status"])
        if params.get("cve"):
            qs = qs.filter(cve__icontains=params["cve"])
        if params.get("asset"):
            qs = qs.filter(asset__public_id=params["asset"])
        if params.get("assignee"):
            qs = qs.filter(assignee__uu_id=params["assignee"])
        if params.get("search"):
            search = params["search"]
            qs = qs.filter(
                Q(title__icontains=search)
                | Q(description__icontains=search)
                | Q(cve__icontains=search)
            )
        if params.get("sla_breached") in {"1", "true", "True"}:
            qs = qs.filter(sla_due__lt=timezone.now()).exclude(
                status__in=[FindingStatus.FIXED, FindingStatus.FALSE_POSITIVE]
            )
        ordering = params.get("ordering", "-last_seen")
        if ordering in {
            "last_seen", "-last_seen", "first_seen", "-first_seen",
            "created_at", "-created_at", "sla_due", "-sla_due",
        }:
            qs = qs.order_by(ordering)
        elif ordering in {"severity", "-severity"}:
            qs = qs.annotate(
                severity_rank=models.Case(
                    *[
                        models.When(severity=name, then=models.Value(rank))
                        for name, rank in SEVERITY_RANK
                    ],
                    default=models.Value(0),
                    output_field=models.IntegerField(),
                )
            ).order_by("-severity_rank" if ordering == "-severity" else "severity_rank")
        return qs

    def perform_update(self, serializer):
        serializer.save()

    def _transition(self, request, finding):
        new_status = request.data.get("status")
        note = request.data.get("note", "")
        if new_status not in FindingStatus.values:
            raise ValidationError({"status": "invalid status"})
        try:
            transition_status(finding, new_status, actor=request.user, note=note)
        except ValueError as exc:
            raise ValidationError({"status": str(exc)}) from exc
        return Response(FindingDetailSerializer(finding).data)

    from rest_framework.decorators import action

    @action(detail=True, methods=["post"], url_path="transition")
    def transition(self, request, public_id=None):
        finding = self.get_object()
        return self._transition(request, finding)

    @action(detail=False, methods=["post"], url_path="bulk-status")
    def bulk_status(self, request):
        ids = request.data.get("ids") or []
        new_status = request.data.get("status")
        note = request.data.get("note", "")
        if new_status not in FindingStatus.values:
            raise ValidationError({"status": "invalid status"})
        if not isinstance(ids, list) or not ids:
            raise ValidationError({"ids": "a non-empty list is required"})
        findings = self.get_queryset().filter(public_id__in=ids)
        changed = bulk_transition_status(
            findings, new_status, actor=request.user, note=note
        )
        return Response({"requested": len(ids), "changed": changed})

    @action(detail=True, methods=["get", "post"], url_path="notes")
    def notes(self, request, public_id=None):
        finding = self.get_object()
        if request.method == "GET":
            from findings.serializers import FindingNoteSerializer

            return Response(
                FindingNoteSerializer(finding.notes.all(), many=True).data
            )
        try:
            note = add_note(finding, request.data.get("body", ""), author=request.user)
        except ValueError as exc:
            raise ValidationError({"body": str(exc)}) from exc
        from findings.serializers import FindingNoteSerializer

        return Response(
            FindingNoteSerializer(note).data, status=status.HTTP_201_CREATED
        )

    @action(detail=True, methods=["post"], url_path="risk-accept")
    def risk_accept(self, request, public_id=None):
        finding = self.get_object()
        until = request.data.get("until")
        until_dt = None
        if until:
            from django.utils.dateparse import parse_datetime

            until_dt = parse_datetime(until)
            if until_dt is None:
                raise ValidationError({"until": "ISO-8601 datetime required"})
        try:
            risk_accept(
                finding,
                actor=request.user,
                reason=request.data.get("reason", ""),
                until=until_dt,
                note=request.data.get("note", ""),
            )
        except ValueError as exc:
            raise ValidationError({"reason": str(exc)}) from exc
        finding.refresh_from_db()
        return Response(FindingDetailSerializer(finding).data)


class AuditEventViewSet(ReadOnlyOrganizationViewSet):
    queryset = AuditEvent.objects.select_related("actor")
    serializer_class = AuditEventSerializer
    permission_classes = [
        IsAuthenticated | permissions.VerifyAPIKey,
        permissions.HasScope,
        permissions.IsAdmin,
    ]

    def get_queryset(self):
        qs = super().get_queryset()
        params = self.request.query_params
        if params.get("action"):
            qs = qs.filter(action=params["action"])
        if params.get("object_type"):
            qs = qs.filter(object_type=params["object_type"])
        if params.get("object_id"):
            qs = qs.filter(object_id=params["object_id"])
        return qs


class WebhookEndpointViewSet(OrganizationScopedViewSet):
    queryset = WebhookEndpoint.objects.all()
    serializer_class = WebhookEndpointSerializer
    permission_classes = [
        IsAuthenticated | permissions.VerifyAPIKey,
        permissions.HasScope,
        permissions.IsAdmin,
    ]


class SavedFilterViewSet(OrganizationScopedViewSet):
    queryset = SavedFilter.objects.all()
    serializer_class = SavedFilterSerializer
    lookup_field = "id"

    def get_queryset(self):
        return (
            SavedFilter.objects.for_organization(self.request.user.organization)
            .filter(Q(owner=self.request.user) | Q(is_shared=True))
        )

    def perform_create(self, serializer):
        serializer.save(
            organization=self.request.user.organization, owner=self.request.user
        )


class ImportReportView(APIView):
    parser_classes = [MultiPartParser, FormParser, JSONParser]
    permission_classes = [
        IsAuthenticated | permissions.VerifyAPIKey,
        permissions.HasScope,
        IsTriageRole,
    ]
    required_scope = "imports:write"

    def get_exception_handler(self):
        return v2_exception_handler

    def post(self, request):
        file_obj = request.FILES.get("file")
        payload = file_obj.read() if file_obj else request.data.get("payload")
        if isinstance(payload, (dict, list)):
            import json

            payload = json.dumps(payload).encode("utf-8")
        if payload is None:
            raise ValidationError({"file": "file or payload is required"})

        importer_name = request.data.get("importer") or request.data.get("importer_name")
        if not importer_name:
            raise ValidationError({"importer": "required"})
        try:
            importer_cls = get_importer(importer_name)
        except KeyError as exc:
            raise ValidationError({"importer": str(exc)}) from exc

        asset_identifier = request.data.get("asset_identifier")
        if not asset_identifier:
            raise ValidationError({"asset_identifier": "required"})

        engagement = None
        engagement_id = request.data.get("engagement")
        if engagement_id:
            engagement = Engagement.objects.for_organization(
                request.user.organization
            ).filter(public_id=engagement_id).first()
            if engagement is None:
                raise ValidationError({"engagement": "not found in this organization"})

        dry_run = str(request.data.get("dry_run", "")).lower() in {"1", "true", "yes"}
        archive = str(request.data.get("archive", "true")).lower() not in {
            "0", "false", "no",
        }

        try:
            result = import_report(
                payload,
                importer_name=importer_cls.name,
                organization=request.user.organization,
                asset_identifier=asset_identifier,
                asset_name=request.data.get("asset_name", ""),
                asset_type=request.data.get("asset_type", "other"),
                scanner=request.data.get("scanner", ""),
                engagement=engagement,
                created_by=request.user,
                file_name=getattr(file_obj, "name", "") or request.data.get("file_name", ""),
                dry_run=dry_run,
                archive=archive,
            )
        except ImporterError as exc:
            return Response(
                {"error": {"code": 400, "message": str(exc), "details": None}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(result.as_dict(), status=status.HTTP_201_CREATED)


class ImporterListView(APIView):
    permission_classes = [IsAuthenticated | permissions.VerifyAPIKey, permissions.HasScope]

    def get_exception_handler(self):
        return v2_exception_handler

    def get(self, request):
        from findings.importers.registry import importer_metadata

        return Response({"importers": importer_metadata()})
