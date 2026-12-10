"""Import, deduplication, lifecycle, and audit services."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import timedelta

from django.conf import settings
from django.core.files.base import ContentFile
from django.core.files.storage import default_storage
from django.db import transaction
from django.utils import timezone

from findings.audit import emit_audit
from findings.fingerprints import (compute_finding_fingerprint,
                                   compute_occurrence_fingerprint)
from findings.importers.base import ImportContext, ImporterError
from findings.importers.registry import get_importer
from findings.models import (Asset, Finding, FindingNote, FindingOccurrence,
                             FindingStatus, ImportJob, ImportStatus, Scan,
                             ScanStatus, Severity, StatusHistory)
from findings.severity import SEVERITY_ORDER, normalize_severity
from findings.webhooks import emit_webhook_event

SLA_DAYS = {
    Severity.CRITICAL: 7,
    Severity.HIGH: 30,
    Severity.MEDIUM: 90,
    Severity.LOW: 180,
    Severity.INFO: None,
    Severity.UNKNOWN: None,
}

ALLOWED_TRANSITIONS = {
    FindingStatus.OPEN: {
        FindingStatus.CONFIRMED,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.RISK_ACCEPTED,
        FindingStatus.FIXED,
        FindingStatus.DUPLICATE,
        FindingStatus.OUT_OF_SCOPE,
    },
    FindingStatus.CONFIRMED: {
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.RISK_ACCEPTED,
        FindingStatus.FIXED,
        FindingStatus.DUPLICATE,
        FindingStatus.OUT_OF_SCOPE,
    },
    FindingStatus.FALSE_POSITIVE: {FindingStatus.OPEN, FindingStatus.CONFIRMED},
    FindingStatus.RISK_ACCEPTED: {FindingStatus.OPEN, FindingStatus.FIXED},
    FindingStatus.FIXED: {FindingStatus.OPEN, FindingStatus.CONFIRMED},
    FindingStatus.DUPLICATE: {FindingStatus.OPEN},
    FindingStatus.OUT_OF_SCOPE: {FindingStatus.OPEN},
}


@dataclass
class ImportResult:
    dry_run: bool
    total: int = 0
    created: int = 0
    updated: int = 0
    occurrences: int = 0
    failed: int = 0
    errors: list = field(default_factory=list)
    job: ImportJob | None = None
    scan: Scan | None = None

    @property
    def status(self):
        return self.job.status if self.job else "dry-run"

    def as_dict(self):
        return {
            "dry_run": self.dry_run,
            "status": self.status,
            "total": self.total,
            "created": self.created,
            "updated": self.updated,
            "occurrences": self.occurrences,
            "failed": self.failed,
            "errors": self.errors,
            "import_job_id": str(self.job.public_id) if self.job else None,
            "scan_id": str(self.scan.public_id) if self.scan else None,
        }


def _actor(user):
    if user is None or not getattr(user, "is_authenticated", False):
        return None
    return user


def _sla_due(severity):
    days = SLA_DAYS.get(severity)
    return timezone.now() + timedelta(days=days) if days else None


def _sla_is_automatic(finding):
    """True if ``sla_due`` was derived from severity rather than set by a user."""
    old_days = SLA_DAYS.get(finding.severity)
    if finding.sla_due is None:
        # No SLA applied for info/unknown severities; a cleared SLA on a
        # severity that has one is a deliberate choice and is preserved.
        return old_days is None
    if old_days is None:
        return False
    expected = timedelta(days=old_days)
    return abs((finding.sla_due - finding.first_seen) - expected) < timedelta(minutes=5)


def _archive_raw_report(organization, job, file_name, payload):
    safe_name = os.path.basename(file_name or "report.bin") or "report.bin"
    path = f"raw_reports/{organization.pk}/{job.public_id}/{safe_name}"
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    return default_storage.save(path, ContentFile(data))


def _validate_dto(dto):
    if dto.title and str(dto.title).strip():
        return
    if dto.rule_id:
        dto.title = str(dto.rule_id)
    elif dto.cve:
        dto.title = str(dto.cve)
    else:
        raise ImporterError("finding has no title, rule id, or CVE")


def import_report(
    payload,
    *,
    importer_name,
    organization,
    asset_identifier,
    asset_name="",
    asset_type="other",
    scanner="",
    engagement=None,
    created_by=None,
    file_name="",
    dry_run=False,
    archive=True,
):
    """Parse and persist a report.

    Parsing is pure and happens before any finding is written. Reimporting the
    same report is idempotent: findings are matched by fingerprint and
    occurrences by ``(scan, occurrence_fingerprint)``.
    """
    if not asset_identifier:
        raise ValueError("asset_identifier is required")

    importer_cls = get_importer(importer_name)
    importer = importer_cls()
    effective_scanner = scanner or importer_cls.scanner or importer_name
    context = ImportContext(
        organization_id=organization.pk,
        scanner=effective_scanner,
        asset_identifier=asset_identifier,
        asset_name=asset_name or asset_identifier,
        asset_type=asset_type,
        engagement_id=getattr(engagement, "pk", engagement),
        source_name=file_name,
    )

    if dry_run:
        result = ImportResult(dry_run=True)
        seen = set()
        for dto in importer.parse(payload, context):
            try:
                _validate_dto(dto)
            except ImporterError as exc:
                result.failed += 1
                result.errors.append(str(exc))
                continue
            result.total += 1
            fingerprint = compute_finding_fingerprint(
                organization_id=organization.pk,
                asset_identifier=asset_identifier,
                rule_id=dto.rule_id,
                cve=dto.cve,
                title=dto.title,
                location=dto.location,
            )
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            exists = Finding.objects.for_organization(organization).filter(
                fingerprint=fingerprint
            ).exists()
            if exists:
                result.updated += 1
            else:
                result.created += 1
        return result

    organization_id = organization.pk
    now = timezone.now()

    asset, asset_created = Asset.objects.for_organization(organization).get_or_create(
        organization=organization,
        asset_type=asset_type,
        identifier=asset_identifier,
        defaults={"name": asset_name or asset_identifier, "metadata": {}},
    )
    if not asset_created and asset_name and asset.name != asset_name:
        asset.name = asset_name
        asset.save(update_fields=["name", "updated_at"])

    scan = Scan.objects.create(
        organization=organization,
        engagement=engagement,
        asset=asset,
        scanner=effective_scanner,
        scan_type="import",
        status=ScanStatus.RUNNING,
        started_at=now,
        importer_name=importer_cls.name,
        importer_version=importer_cls.version,
    )
    job = ImportJob.objects.create(
        organization=organization,
        scan=scan,
        scanner=effective_scanner,
        importer_name=importer_cls.name,
        importer_version=importer_cls.version,
        status=ImportStatus.RUNNING,
        file_name=file_name,
        started_at=now,
        created_by=_actor(created_by),
    )
    emit_audit(
        organization=organization,
        action="import.started",
        actor=_actor(created_by),
        object_type="import_job",
        object_id=job.public_id,
        metadata={"scanner": effective_scanner, "importer": importer_cls.name},
    )

    result = ImportResult(dry_run=False, job=job, scan=scan)
    try:
        dtos = list(importer.parse(payload, context))
    except Exception as exc:
        job.status = ImportStatus.FAILED
        job.finished_at = timezone.now()
        job.errors = [str(exc)]
        job.save(update_fields=["status", "finished_at", "errors", "updated_at"])
        scan.status = ScanStatus.FAILED
        scan.finished_at = timezone.now()
        scan.save(update_fields=["status", "finished_at", "updated_at"])
        emit_audit(
            organization=organization,
            action="import.failed",
            actor=_actor(created_by),
            object_type="import_job",
            object_id=job.public_id,
            metadata={"error": str(exc)},
        )
        raise ImporterError(str(exc)) from exc

    try:
        with transaction.atomic():
            if archive:
                try:
                    job.raw_report_path = _archive_raw_report(
                        organization, job, file_name, payload
                    )
                    scan.raw_report_path = job.raw_report_path
                except Exception as exc:  # storage problems must be visible
                    result.errors.append(f"raw report archive failed: {exc}")

            for dto in dtos:
                result.total += 1
                try:
                    _validate_dto(dto)
                except ImporterError as exc:
                    result.failed += 1
                    result.errors.append(str(exc))
                    continue

                severity = normalize_severity(dto.severity)
                cvss = dto.cvss_score
                fingerprint = compute_finding_fingerprint(
                    organization_id=organization_id,
                    asset_identifier=asset_identifier,
                    rule_id=dto.rule_id,
                    cve=dto.cve,
                    title=dto.title,
                    location=dto.location,
                )
                defaults = {
                    "asset": asset,
                    "title": str(dto.title)[:512],
                    "description": dto.description or "",
                    "remediation": dto.remediation or "",
                    "severity": severity,
                    "cvss_score": cvss,
                    "cve": (dto.cve or "")[:64],
                    "cwe": (dto.cwe or "")[:64],
                    "rule_id": (dto.rule_id or "")[:255],
                    "first_seen": now,
                    "last_seen": now,
                    "sla_due": _sla_due(severity),
                    "tags": dto.tags or [],
                    "metadata": dto.metadata or {},
                }
                finding, created = Finding.objects.for_organization(
                    organization
                ).get_or_create(
                    organization=organization,
                    fingerprint=fingerprint,
                    defaults=defaults,
                )
                if created:
                    result.created += 1
                else:
                    result.updated += 1
                    update_fields = ["last_seen", "updated_at"]
                    finding.last_seen = now
                    if SEVERITY_ORDER.get(severity, 0) > SEVERITY_ORDER.get(
                        finding.severity, 0
                    ):
                        if _sla_is_automatic(finding):
                            new_days = SLA_DAYS.get(severity)
                            finding.sla_due = (
                                finding.first_seen + timedelta(days=new_days)
                                if new_days
                                else None
                            )
                            update_fields.append("sla_due")
                        finding.severity = severity
                        update_fields.append("severity")
                    if cvss is not None and finding.cvss_score is None:
                        finding.cvss_score = cvss
                        update_fields.append("cvss_score")
                    merged = dict(finding.metadata or {})
                    merged.update(dto.metadata or {})
                    finding.metadata = merged
                    update_fields.append("metadata")
                    finding.save(update_fields=update_fields)

                occurrence_fp = compute_occurrence_fingerprint(
                    fingerprint, dto.location, dto.evidence
                )
                _, occ_created = FindingOccurrence.objects.for_organization(
                    organization
                ).get_or_create(
                    organization=organization,
                    scan=scan,
                    occurrence_fingerprint=occurrence_fp,
                    defaults={
                        "finding": finding,
                        "location": dto.location or "",
                        "evidence": dto.evidence or "",
                        "first_seen": now,
                        "last_seen": now,
                        "metadata": dto.metadata or {},
                    },
                )
                result.occurrences += 1 if occ_created else 0

            result.job.status = (
                ImportStatus.PARTIAL if result.failed else ImportStatus.SUCCEEDED
            )
            result.job.total = result.total
            result.job.created_count = result.created
            result.job.updated_count = result.updated
            result.job.occurrence_count = result.occurrences
            result.job.failed_count = result.failed
            result.job.errors = result.errors[:100]
            result.job.finished_at = timezone.now()
            result.job.save(
                update_fields=[
                    "status",
                    "total",
                    "created_count",
                    "updated_count",
                    "occurrence_count",
                    "failed_count",
                    "errors",
                    "finished_at",
                    "raw_report_path",
                    "updated_at",
                ]
            )

            scan.status = ScanStatus.COMPLETED
            scan.finished_at = timezone.now()
            scan.raw_report_path = result.job.raw_report_path
            scan.metadata = {
                "import_job": str(result.job.public_id),
                "findings": result.total,
                "created": result.created,
                "updated": result.updated,
                "occurrences": result.occurrences,
            }
            scan.save(
                update_fields=[
                    "status",
                    "finished_at",
                    "raw_report_path",
                    "metadata",
                    "updated_at",
                ]
            )

            emit_audit(
                organization=organization,
                action="import.completed",
                actor=_actor(created_by),
                object_type="import_job",
                object_id=result.job.public_id,
                metadata=result.as_dict(),
            )
    except Exception as exc:
        result.job.refresh_from_db()
        result.job.status = ImportStatus.FAILED
        result.job.errors = (result.job.errors or []) + [str(exc)]
        result.job.finished_at = timezone.now()
        result.job.save(update_fields=["status", "errors", "finished_at", "updated_at"])
        scan.status = ScanStatus.FAILED
        scan.save(update_fields=["status", "updated_at"])
        raise

    emit_webhook_event(
        organization=organization,
        event="import.completed",
        payload=result.as_dict(),
        actor=_actor(created_by),
    )
    return result


def transition_status(finding, to_status, *, actor=None, note="", force=False):
    if to_status == finding.status:
        return finding
    if to_status not in FindingStatus.values:
        raise ValueError(f"invalid finding status: {to_status}")
    if not force and to_status not in ALLOWED_TRANSITIONS.get(finding.status, set()):
        raise ValueError(f"cannot transition {finding.status} -> {to_status}")

    previous = finding.status
    with transaction.atomic():
        finding.status = to_status
        finding.save(update_fields=["status", "updated_at"])
        StatusHistory.objects.create(
            organization=finding.organization,
            finding=finding,
            from_status=previous,
            to_status=to_status,
            actor=_actor(actor),
            note=note or "",
        )
        emit_audit(
            organization=finding.organization,
            actor=_actor(actor),
            action="finding.status_changed",
            object_type="finding",
            object_id=finding.public_id,
            metadata={"from": previous, "to": to_status, "note": note or ""},
        )
        emit_webhook_event(
            organization=finding.organization,
            event="finding.status_changed",
            payload={
                "finding_id": str(finding.public_id),
                "from": previous,
                "to": to_status,
                "severity": finding.severity,
            },
            actor=_actor(actor),
        )
    return finding


def bulk_transition_status(findings, to_status, *, actor=None, note=""):
    changed = 0
    for finding in findings:
        try:
            transition_status(finding, to_status, actor=actor, note=note)
            changed += 1
        except ValueError:
            continue
    return changed


def add_note(finding, body, *, author=None):
    if not body or not str(body).strip():
        raise ValueError("note body is required")
    note = FindingNote.objects.create(
        organization=finding.organization,
        finding=finding,
        author=_actor(author),
        body=body,
    )
    emit_audit(
        organization=finding.organization,
        actor=_actor(author),
        action="finding.note_added",
        object_type="finding",
        object_id=finding.public_id,
        metadata={"note_id": note.id},
    )
    return note


def risk_accept(finding, *, actor, reason, until=None, note=""):
    if not reason or not str(reason).strip():
        raise ValueError("risk-acceptance reason is required")
    if until is not None:
        # Match the project's datetime convention (USE_TZ=False stores naive
        # values), so ISO-8601 input with an offset does not raise TypeError.
        if timezone.is_aware(until) and not settings.USE_TZ:
            until = timezone.make_naive(until)
        elif timezone.is_naive(until) and settings.USE_TZ:
            until = timezone.make_aware(until)
        if until <= timezone.now():
            raise ValueError("risk acceptance expiry must be in the future")
    with transaction.atomic():
        finding.risk_accepted_by = _actor(actor)
        finding.risk_accepted_until = until
        finding.risk_acceptance_reason = reason
        finding.save(
            update_fields=[
                "risk_accepted_by",
                "risk_accepted_until",
                "risk_acceptance_reason",
                "updated_at",
            ]
        )
        transition_status(
            finding,
            FindingStatus.RISK_ACCEPTED,
            actor=actor,
            note=note or reason,
            force=True,
        )
        emit_audit(
            organization=finding.organization,
            actor=_actor(actor),
            action="finding.risk_accepted",
            object_type="finding",
            object_id=finding.public_id,
            metadata={"until": until.isoformat() if until else None},
        )
    return finding
