"""Canonical, scanner-agnostic findings model (3.0-beta).

The legacy per-scanner result tables remain for compatibility. New imports
write here. Every model that holds tenant data carries an ``organization``
foreign key and uses :class:`findings.managers.OrganizationScopedManager`.
"""

import uuid

from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from common.fields import EncryptedTextField
from findings.managers import OrganizationScopedManager
from findings.severity_levels import Severity  # noqa: F401  (re-exported)


class FindingStatus(models.TextChoices):
    OPEN = "open", "Open"
    CONFIRMED = "confirmed", "Confirmed"
    FALSE_POSITIVE = "false_positive", "False positive"
    RISK_ACCEPTED = "risk_accepted", "Risk accepted"
    FIXED = "fixed", "Fixed"
    DUPLICATE = "duplicate", "Duplicate"
    OUT_OF_SCOPE = "out_of_scope", "Out of scope"


class AssetType(models.TextChoices):
    WEB = "web", "Web application"
    NETWORK = "network", "Network host"
    REPOSITORY = "repository", "Source repository"
    CONTAINER = "container", "Container image"
    CLOUD = "cloud", "Cloud account"
    OTHER = "other", "Other"


class ScanStatus(models.TextChoices):
    QUEUED = "queued", "Queued"
    RUNNING = "running", "Running"
    COMPLETED = "completed", "Completed"
    FAILED = "failed", "Failed"
    CANCELLED = "cancelled", "Cancelled"


class ImportStatus(models.TextChoices):
    PENDING = "pending", "Pending"
    RUNNING = "running", "Running"
    SUCCEEDED = "succeeded", "Succeeded"
    PARTIAL = "partial", "Partial"
    FAILED = "failed", "Failed"


class EngagementStatus(models.TextChoices):
    PLANNED = "planned", "Planned"
    ACTIVE = "active", "Active"
    CLOSED = "closed", "Closed"


class TimeStampedModel(models.Model):
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


class TenantModel(TimeStampedModel):
    organization = models.ForeignKey(
        "user_management.Organization",
        on_delete=models.CASCADE,
        related_name="+",
        db_index=True,
    )

    objects = OrganizationScopedManager()

    class Meta:
        abstract = True


class Asset(TenantModel):
    """A thing that can be scanned and can own findings."""

    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField(max_length=512)
    asset_type = models.CharField(
        max_length=32, choices=AssetType.choices, default=AssetType.OTHER
    )
    identifier = models.CharField(
        max_length=1024,
        help_text="Stable identifier: URL, hostname, repository, image digest, account id.",
    )
    criticality = models.PositiveSmallIntegerField(
        default=3, validators=[MinValueValidator(1), MaxValueValidator(5)]
    )
    owner = models.CharField(max_length=255, blank=True)
    tags = models.JSONField(default=list, blank=True)
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "asset_type", "identifier"],
                name="findings_asset_unique_org_type_identifier",
            )
        ]
        indexes = [
            models.Index(fields=["organization", "asset_type"]),
        ]

    def __str__(self):
        return self.name


class Engagement(TenantModel):
    """A time-boxed piece of work, usually for one client."""

    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    client_name = models.CharField(max_length=255, blank=True)
    status = models.CharField(
        max_length=32, choices=EngagementStatus.choices, default=EngagementStatus.ACTIVE
    )
    starts_on = models.DateField(null=True, blank=True)
    ends_on = models.DateField(null=True, blank=True)
    created_by = models.ForeignKey(
        "user_management.UserProfile",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings_engagements_created",
    )

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "name"],
                name="findings_engagement_unique_org_name",
            )
        ]

    def __str__(self):
        return self.name


class Scan(TenantModel):
    """One execution or import of a scanner."""

    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    engagement = models.ForeignKey(
        Engagement, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="scans",
    )
    asset = models.ForeignKey(
        Asset, on_delete=models.SET_NULL, null=True, blank=True, related_name="scans"
    )
    scanner = models.CharField(max_length=128)
    scan_type = models.CharField(max_length=64, blank=True)
    external_id = models.CharField(
        max_length=255,
        blank=True,
        help_text="Scanner job id or legacy scan id used for idempotent backfills.",
    )
    status = models.CharField(
        max_length=32, choices=ScanStatus.choices, default=ScanStatus.COMPLETED
    )
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    importer_name = models.CharField(max_length=128, blank=True)
    importer_version = models.CharField(max_length=64, blank=True)
    raw_report_path = models.CharField(max_length=1024, blank=True)
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            # Scans that carry an external id (legacy backfill, scanner job id)
            # are idempotent: one row per (organization, importer, external id).
            models.UniqueConstraint(
                fields=["organization", "importer_name", "external_id"],
                condition=~models.Q(external_id=""),
                name="findings_scan_unique_external_id",
            )
        ]
        indexes = [
            models.Index(fields=["organization", "scanner"]),
            models.Index(fields=["organization", "status"]),
        ]

    def __str__(self):
        return f"{self.scanner} scan {self.public_id}"


class Finding(TenantModel):
    """The canonical, deduplicated issue."""

    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    asset = models.ForeignKey(
        Asset, on_delete=models.CASCADE, related_name="findings"
    )
    fingerprint = models.CharField(max_length=64)
    title = models.CharField(max_length=512)
    description = models.TextField(blank=True)
    remediation = models.TextField(blank=True)
    severity = models.CharField(
        max_length=16, choices=Severity.choices, default=Severity.UNKNOWN
    )
    cvss_score = models.DecimalField(
        max_digits=3, decimal_places=1, null=True, blank=True
    )
    cve = models.CharField(max_length=64, blank=True)
    cwe = models.CharField(max_length=64, blank=True)
    rule_id = models.CharField(max_length=255, blank=True)
    status = models.CharField(
        max_length=32, choices=FindingStatus.choices, default=FindingStatus.OPEN
    )
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)
    sla_due = models.DateTimeField(null=True, blank=True)
    assignee = models.ForeignKey(
        "user_management.UserProfile",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings_assigned",
    )
    tags = models.JSONField(default=list, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    risk_accepted_by = models.ForeignKey(
        "user_management.UserProfile",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings_risk_accepted",
    )
    risk_accepted_until = models.DateTimeField(null=True, blank=True)
    risk_acceptance_reason = models.TextField(blank=True)
    duplicate_of = models.ForeignKey(
        "self", on_delete=models.SET_NULL, null=True, blank=True,
        related_name="duplicates",
    )

    class Meta:
        ordering = ["-last_seen", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "fingerprint"],
                name="findings_finding_unique_org_fingerprint",
            )
        ]
        indexes = [
            models.Index(fields=["organization", "severity", "status"]),
            models.Index(fields=["organization", "asset"]),
            models.Index(fields=["organization", "sla_due"]),
            models.Index(fields=["assignee", "status"]),
        ]

    def __str__(self):
        return self.title


class FindingOccurrence(TenantModel):
    """Where and when a scanner observed a finding."""

    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    finding = models.ForeignKey(
        Finding, on_delete=models.CASCADE, related_name="occurrences"
    )
    scan = models.ForeignKey(
        Scan, on_delete=models.CASCADE, related_name="occurrences"
    )
    occurrence_fingerprint = models.CharField(max_length=64)
    location = models.TextField(blank=True)
    evidence = models.TextField(blank=True)
    status = models.CharField(
        max_length=32, choices=FindingStatus.choices, default=FindingStatus.OPEN
    )
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now)
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-last_seen", "-id"]
        constraints = [
            models.UniqueConstraint(
                fields=["scan", "occurrence_fingerprint"],
                name="findings_occurrence_unique_scan_fingerprint",
            )
        ]
        indexes = [
            models.Index(fields=["organization", "finding"]),
            models.Index(fields=["scan"]),
        ]


class StatusHistory(TenantModel):
    finding = models.ForeignKey(
        Finding, on_delete=models.CASCADE, related_name="status_history"
    )
    from_status = models.CharField(max_length=32, choices=FindingStatus.choices)
    to_status = models.CharField(max_length=32, choices=FindingStatus.choices)
    actor = models.ForeignKey(
        "user_management.UserProfile",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings_status_changes",
    )
    note = models.TextField(blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["organization", "finding", "created_at"])]


class FindingNote(TenantModel):
    finding = models.ForeignKey(
        Finding, on_delete=models.CASCADE, related_name="notes"
    )
    author = models.ForeignKey(
        "user_management.UserProfile",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings_notes",
    )
    body = models.TextField()

    class Meta:
        ordering = ["-created_at"]


class ScannerConfig(TenantModel):
    scanner = models.CharField(max_length=128)
    display_name = models.CharField(max_length=255, blank=True)
    enabled = models.BooleanField(default=True)
    credentials = EncryptedTextField(
        blank=True, help_text="Encrypted scanner credentials (ADR 0006)."
    )
    config = models.JSONField(default=dict, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "scanner"],
                name="findings_scannerconfig_unique_org_scanner",
            )
        ]

    def __str__(self):
        return f"{self.organization_id}:{self.scanner}"


class ImportJob(TenantModel):
    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    scan = models.ForeignKey(
        Scan, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="import_jobs",
    )
    scanner = models.CharField(max_length=128)
    importer_name = models.CharField(max_length=128)
    importer_version = models.CharField(max_length=64, blank=True)
    status = models.CharField(
        max_length=32, choices=ImportStatus.choices, default=ImportStatus.PENDING
    )
    file_name = models.CharField(max_length=512, blank=True)
    raw_report_path = models.CharField(max_length=1024, blank=True)
    total = models.PositiveIntegerField(default=0)
    created_count = models.PositiveIntegerField(default=0)
    updated_count = models.PositiveIntegerField(default=0)
    occurrence_count = models.PositiveIntegerField(default=0)
    failed_count = models.PositiveIntegerField(default=0)
    errors = models.JSONField(default=list, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(
        "user_management.UserProfile",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings_import_jobs",
    )

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["organization", "status"])]


class AuditEvent(TenantModel):
    ACTION_CHOICES = [
        ("import.started", "Import started"),
        ("import.completed", "Import completed"),
        ("import.failed", "Import failed"),
        ("finding.status_changed", "Finding status changed"),
        ("finding.note_added", "Finding note added"),
        ("finding.risk_accepted", "Finding risk accepted"),
        ("scan.created", "Scan created"),
        ("api_key.created", "API key created"),
        ("webhook.queued", "Webhook queued"),
        ("auth.login", "User logged in"),
        ("auth.logout", "User logged out"),
        ("scan.launched", "Scan launched"),
        ("scan.blocked", "Scan blocked by target policy"),
        ("export.requested", "Export requested"),
        ("org.created", "Organization created"),
        ("org.updated", "Organization updated"),
        ("api_key.rotated", "API key rotated"),
        ("api_key.deleted", "API key deleted"),
        ("settings.updated", "Scanner or integration settings updated"),
        ("settings.deleted", "Scanner or integration settings deleted"),
        ("user.invited", "User invited"),
    ]

    actor = models.ForeignKey(
        "user_management.UserProfile",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="findings_audit_events",
    )
    action = models.CharField(max_length=64, choices=ACTION_CHOICES)
    object_type = models.CharField(max_length=64, blank=True)
    object_id = models.CharField(max_length=128, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["organization", "action", "created_at"]),
            models.Index(fields=["organization", "object_type", "object_id"]),
        ]


class SavedFilter(TenantModel):
    name = models.CharField(max_length=255)
    owner = models.ForeignKey(
        "user_management.UserProfile",
        on_delete=models.CASCADE,
        related_name="findings_saved_filters",
    )
    query = models.JSONField(default=dict, blank=True)
    is_shared = models.BooleanField(default=False)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "owner", "name"],
                name="findings_savedfilter_unique_org_owner_name",
            )
        ]


class WebhookEndpoint(TenantModel):
    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    url = models.URLField(max_length=2048)
    description = models.CharField(max_length=255, blank=True)
    secret = EncryptedTextField()
    events = models.JSONField(default=list, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        ordering = ["id"]


class WebhookDelivery(TenantModel):
    endpoint = models.ForeignKey(
        WebhookEndpoint, on_delete=models.CASCADE, related_name="deliveries"
    )
    event = models.CharField(max_length=64)
    payload = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=32, default="pending")
    response_code = models.PositiveIntegerField(null=True, blank=True)
    attempts = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ["-created_at"]
