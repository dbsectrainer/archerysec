"""DRF serializers for API v2."""

from rest_framework import serializers

from common.validation import UnsafeTarget, validate_outbound_url

from findings.models import (Asset, AuditEvent, Engagement, Finding,
                             FindingNote, FindingOccurrence, ImportJob, Scan,
                             SavedFilter, StatusHistory, WebhookEndpoint)


class AssetSerializer(serializers.ModelSerializer):
    class Meta:
        model = Asset
        fields = [
            "public_id", "name", "asset_type", "identifier", "criticality",
            "owner", "tags", "metadata", "created_at", "updated_at",
        ]
        read_only_fields = ["public_id", "created_at", "updated_at"]


class EngagementSerializer(serializers.ModelSerializer):
    class Meta:
        model = Engagement
        fields = [
            "public_id", "name", "description", "client_name", "status",
            "starts_on", "ends_on", "created_at", "updated_at",
        ]
        read_only_fields = ["public_id", "created_at", "updated_at"]


class ScanSerializer(serializers.ModelSerializer):
    asset = AssetSerializer(read_only=True)

    class Meta:
        model = Scan
        fields = [
            "public_id", "asset", "scanner", "scan_type", "status",
            "started_at", "finished_at", "importer_name", "importer_version",
            "metadata", "created_at", "updated_at",
        ]
        read_only_fields = fields


class FindingOccurrenceSerializer(serializers.ModelSerializer):
    scan_id = serializers.UUIDField(source="scan.public_id", read_only=True)

    class Meta:
        model = FindingOccurrence
        fields = [
            "public_id", "scan_id", "location", "evidence", "status",
            "first_seen", "last_seen", "metadata",
        ]
        read_only_fields = fields


class StatusHistorySerializer(serializers.ModelSerializer):
    actor_email = serializers.EmailField(source="actor.email", read_only=True)

    class Meta:
        model = StatusHistory
        fields = [
            "id", "from_status", "to_status", "actor_email", "note",
            "created_at",
        ]
        read_only_fields = fields


class FindingNoteSerializer(serializers.ModelSerializer):
    author_email = serializers.EmailField(source="author.email", read_only=True)

    class Meta:
        model = FindingNote
        fields = ["id", "body", "author_email", "created_at"]
        read_only_fields = ["id", "author_email", "created_at"]


class FindingListSerializer(serializers.ModelSerializer):
    asset_name = serializers.CharField(source="asset.name", read_only=True)
    asset_identifier = serializers.CharField(source="asset.identifier", read_only=True)
    assignee_email = serializers.EmailField(source="assignee.email", read_only=True)
    occurrence_count = serializers.IntegerField(read_only=True)

    class Meta:
        model = Finding
        fields = [
            "public_id", "title", "severity", "status", "cve", "cwe", "rule_id",
            "asset_name", "asset_identifier", "assignee_email", "tags",
            "first_seen", "last_seen", "sla_due", "occurrence_count",
        ]
        read_only_fields = fields


class FindingDetailSerializer(FindingListSerializer):
    occurrences = FindingOccurrenceSerializer(many=True, read_only=True)
    status_history = StatusHistorySerializer(many=True, read_only=True)
    notes = FindingNoteSerializer(many=True, read_only=True)

    class Meta(FindingListSerializer.Meta):
        fields = FindingListSerializer.Meta.fields + [
            "description", "remediation", "cvss_score", "metadata",
            "risk_accepted_by", "risk_accepted_until", "risk_acceptance_reason",
            "occurrences", "status_history", "notes",
        ]
        read_only_fields = fields


class FindingTriageSerializer(serializers.Serializer):
    """Writable subset for PATCH /findings/{id}/."""

    assignee = serializers.UUIDField(required=False, allow_null=True)
    tags = serializers.ListField(child=serializers.CharField(), required=False)
    sla_due = serializers.DateTimeField(required=False, allow_null=True)

    def validate_assignee(self, value):
        if value is None or self.instance is None:
            return value
        from user_management.models import UserProfile

        if not UserProfile.objects.filter(
            uu_id=value, organization=self.instance.organization
        ).exists():
            raise serializers.ValidationError(
                "Assignee not found in this organization."
            )
        return value

    def update(self, instance, validated_data):
        assignee_id = validated_data.pop("assignee", "__unset__")
        if assignee_id != "__unset__":
            if assignee_id is None:
                instance.assignee = None
            else:
                from user_management.models import UserProfile

                instance.assignee = UserProfile.objects.get(
                    uu_id=assignee_id,
                    organization=instance.organization,
                )
        for key, value in validated_data.items():
            setattr(instance, key, value)
        instance.save()
        return instance


class ImportJobSerializer(serializers.ModelSerializer):
    scan_id = serializers.UUIDField(source="scan.public_id", read_only=True)
    created_by_email = serializers.EmailField(source="created_by.email", read_only=True)

    class Meta:
        model = ImportJob
        fields = [
            "public_id", "scan_id", "scanner", "importer_name", "importer_version",
            "status", "file_name", "total", "created_count", "updated_count",
            "occurrence_count", "failed_count", "errors", "created_by_email",
            "started_at", "finished_at", "created_at",
        ]
        read_only_fields = fields


class AuditEventSerializer(serializers.ModelSerializer):
    actor_email = serializers.EmailField(source="actor.email", read_only=True)

    class Meta:
        model = AuditEvent
        fields = [
            "id", "action", "actor_email", "object_type", "object_id",
            "metadata", "ip_address", "created_at",
        ]
        read_only_fields = fields


class WebhookEndpointSerializer(serializers.ModelSerializer):
    secret = serializers.CharField(write_only=True, required=True)

    def validate_url(self, value):
        try:
            validate_outbound_url(value)
        except UnsafeTarget as exc:
            raise serializers.ValidationError(str(exc))
        return value

    class Meta:
        model = WebhookEndpoint
        fields = [
            "public_id", "url", "description", "events", "is_active",
            "secret", "created_at", "updated_at",
        ]
        read_only_fields = ["public_id", "created_at", "updated_at"]


class SavedFilterSerializer(serializers.ModelSerializer):
    class Meta:
        model = SavedFilter
        fields = ["id", "name", "query", "is_shared", "created_at", "updated_at"]
        read_only_fields = ["id", "created_at", "updated_at"]
