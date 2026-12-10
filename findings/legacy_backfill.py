"""Backfill the legacy per-scanner tables into the canonical findings model.

The backfill is deterministic and idempotent: a legacy scan is represented by a
``Scan`` with ``importer_name='legacy-backfill'`` and an ``external_id`` of
``<source>:<legacy scan id>``; findings are matched by fingerprint and
occurrences by the deterministic occurrence fingerprint.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from django.db import transaction
from django.db.models import Count, Q
from django.utils import timezone

from findings.fingerprints import (compute_finding_fingerprint,
                                   compute_occurrence_fingerprint)
from findings.models import (Asset, Finding, FindingOccurrence, FindingStatus,
                             Scan, ScanStatus, Severity)
from findings.severity import normalize_severity


@dataclass
class SourceDefinition:
    name: str
    result_model: str
    scan_model: str
    asset_type: str
    title_field: str
    description_fields: tuple[str, ...] = ()
    remediation_fields: tuple[str, ...] = ()
    severity_fields: tuple[str, ...] = ()
    location_fields: tuple[str, ...] = ()
    extra_asset_field: str | None = None


SOURCES = [
    SourceDefinition(
        "web", "webscanners.models.WebScanResultsDb", "webscanners.models.WebScansDb",
        "web", "title", ("description",), ("solution",), ("severity",), ("url",),
    ),
    SourceDefinition(
        "network", "networkscanners.models.NetworkScanResultsDb",
        "networkscanners.models.NetworkScanDb", "network", "title",
        ("description",), ("solution",), ("severity",), ("ip", "port"),
    ),
    SourceDefinition(
        "static", "staticscanners.models.StaticScanResultsDb",
        "staticscanners.models.StaticScansDb", "repository", "title",
        ("description",), ("solution",), ("severity",), ("fileName", "filePath"),
    ),
    SourceDefinition(
        "cloud", "cloudscanners.models.CloudScansResultsDb",
        "cloudscanners.models.CloudScansDb", "cloud", "title",
        ("description",), ("solution",), ("severity",),
        ("resourceName", "resourceId", "cloudAccountId"),
    ),
    SourceDefinition(
        "pentest", "pentest.models.PentestScanResultsDb",
        "pentest.models.PentestScanDb", "web", "vuln_name",
        ("description",), ("solution",), ("severity",), ("vuln_url",),
    ),
    SourceDefinition(
        "inspec", "compliance.models.InspecScanResultsDb",
        "compliance.models.InspecScanDb", "cloud", "Name",
        ("controls_desc", "controls_descriptions"), ("controls_tags_fix",),
        ("controls_tags_severity",), ("controls_id",),
    ),
    SourceDefinition(
        "dockle", "compliance.models.DockleScanResultsDb",
        "compliance.models.DockleScanDb", "container", "title",
        ("alerts",), (), ("level",), ("code",),
    ),
    SourceDefinition(
        "nikto", "tools.models.NiktoVulnDb", "tools.models.NiktoResultDb",
        "web", "discription", (), (), (), ("hostname", "uri"),
    ),
]


@dataclass
class BackfillReport:
    dry_run: bool
    per_source: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)
    created: int = 0
    updated: int = 0
    occurrences: int = 0
    skipped: int = 0

    def add(self, source, created=0, updated=0, occurrences=0, skipped=0, error=None):
        bucket = self.per_source.setdefault(
            source, {"created": 0, "updated": 0, "occurrences": 0, "skipped": 0}
        )
        bucket["created"] += created
        bucket["updated"] += updated
        bucket["occurrences"] += occurrences
        bucket["skipped"] += skipped
        if error:
            self.errors.append({"source": source, "error": str(error)})

    def as_dict(self):
        return {
            "dry_run": self.dry_run,
            "created": self.created,
            "updated": self.updated,
            "occurrences": self.occurrences,
            "skipped": self.skipped,
            "per_source": self.per_source,
            "errors": self.errors,
        }


def _resolve(path):
    module_name, class_name = path.rsplit(".", 1)
    module = __import__(module_name, fromlist=[class_name])
    return getattr(module, class_name)


def _first(row, fields, default=""):
    for field in fields:
        value = getattr(row, field, None)
        if value not in (None, ""):
            return str(value)
    return default


def _status(row):
    false_positive = getattr(row, "false_positive", None)
    if str(false_positive).strip().lower() == "yes":
        return FindingStatus.FALSE_POSITIVE
    raw = str(getattr(row, "vuln_status", "") or "").strip().lower()
    if raw in {"closed", "fixed", "resolved"}:
        return FindingStatus.FIXED
    if raw in {"risk accepted", "risk_accepted", "accepted"}:
        return FindingStatus.RISK_ACCEPTED
    if raw in {"duplicate"}:
        return FindingStatus.DUPLICATE
    if raw in {"false positive", "false_positive", "falsepositive"}:
        return FindingStatus.FALSE_POSITIVE
    if raw in {"out of scope", "out_of_scope"}:
        return FindingStatus.OUT_OF_SCOPE
    if raw in {"confirmed"}:
        return FindingStatus.CONFIRMED
    return FindingStatus.OPEN


def _location(row, fields):
    values = [str(getattr(row, field, "") or "") for field in fields]
    return ":".join(value for value in values if value) or str(getattr(row, "pk", ""))


def _asset_identifier(source, row, legacy_scan):
    if legacy_scan is not None:
        for field in ("scan_url", "ip", "project_name", "cloudAccountId", "scan_ip"):
            value = getattr(legacy_scan, field, None)
            if value:
                return str(value)
    return _location(row, source.location_fields) or f"legacy-{source.name}-{row.pk}"


def run_backfill(organization, *, sources=None, dry_run=False, limit=None, created_by=None):
    selected = [source for source in SOURCES if not sources or source.name in sources]
    report = BackfillReport(dry_run=dry_run)
    seen_fingerprints = set()

    for source in selected:
        result_model = _resolve(source.result_model)
        scan_model = _resolve(source.scan_model)
        rows = result_model.objects.filter(organization=organization)
        if limit:
            rows = rows[:limit]
        scan_ids = {str(scan_id) for scan_id in rows.values_list("scan_id", flat=True)}
        legacy_scans = {
            str(scan.scan_id): scan
            for scan in scan_model.objects.filter(
                organization=organization, scan_id__in=scan_ids
            )
        }

        if dry_run:
            pending = set()
            skipped = 0
            for row in rows.iterator():
                legacy_scan = legacy_scans.get(str(row.scan_id))
                title = _first(row, [source.title_field], default="")
                if not title:
                    skipped += 1
                    continue
                asset_identifier = _asset_identifier(source, row, legacy_scan)
                fingerprint = compute_finding_fingerprint(
                    organization_id=organization.pk,
                    asset_identifier=asset_identifier,
                    rule_id=str(getattr(row, "vuln_id", "") or ""),
                    cve="",
                    title=title,
                    location=_location(row, source.location_fields),
                )
                pending.add(fingerprint)
            existing = set(
                Finding.objects.for_organization(organization)
                .filter(fingerprint__in=pending)
                .values_list("fingerprint", flat=True)
            )
            created = len(pending - existing)
            updated = len(pending & existing)
            report.created += created
            report.updated += updated
            report.add(source.name, created=created, updated=updated, skipped=skipped)
            continue

        with transaction.atomic():
            for row in rows.iterator():
                try:
                    legacy_scan = legacy_scans.get(str(row.scan_id))
                    title = _first(row, [source.title_field], default="")
                    if not title:
                        report.add(source.name, skipped=1)
                        continue
                    asset_identifier = _asset_identifier(source, row, legacy_scan)
                    asset, _ = Asset.objects.for_organization(organization).get_or_create(
                        organization=organization,
                        asset_type=source.asset_type,
                        identifier=asset_identifier,
                        # Marks backfill-created assets so rollback can tell
                        # them apart from pre-existing ones.
                        defaults={
                            "name": asset_identifier,
                            "metadata": {"legacy_source": source.name},
                        },
                    )
                    external_id = f"{source.name}:{row.scan_id}"
                    scan, _ = Scan.objects.for_organization(organization).get_or_create(
                        organization=organization,
                        importer_name="legacy-backfill",
                        external_id=external_id,
                        defaults={
                            "scanner": source.name,
                            "scan_type": "legacy",
                            "status": ScanStatus.COMPLETED,
                            "asset": asset,
                            "finished_at": timezone.now(),
                            "metadata": {"legacy_source": source.name},
                        },
                    )
                    severity = normalize_severity(
                        _first(row, source.severity_fields, default="unknown")
                    )
                    location = _location(row, source.location_fields)
                    fingerprint = compute_finding_fingerprint(
                        organization_id=organization.pk,
                        asset_identifier=asset_identifier,
                        rule_id=str(getattr(row, "vuln_id", "") or ""),
                        cve="",
                        title=title,
                        location=location,
                    )
                    created_at = getattr(row, "date_time", None) or timezone.now()
                    finding, created = Finding.objects.for_organization(
                        organization
                    ).get_or_create(
                        organization=organization,
                        fingerprint=fingerprint,
                        defaults={
                            "asset": asset,
                            "title": title[:512],
                            "description": _first(row, source.description_fields),
                            "remediation": _first(row, source.remediation_fields),
                            "severity": severity,
                            "rule_id": str(getattr(row, "vuln_id", "") or "")[:255],
                            "status": _status(row),
                            "first_seen": created_at,
                            "last_seen": created_at,
                            "metadata": {"legacy_source": source.name},
                        },
                    )
                    occurrence_fp = compute_occurrence_fingerprint(
                        fingerprint, location, f"legacy:{source.name}:{row.pk}"
                    )
                    _, occ_created = FindingOccurrence.objects.for_organization(
                        organization
                    ).get_or_create(
                        organization=organization,
                        scan=scan,
                        occurrence_fingerprint=occurrence_fp,
                        defaults={
                            "finding": finding,
                            "location": location,
                            "status": finding.status,
                        },
                    )
                    report.created += int(created)
                    report.updated += int(not created)
                    report.occurrences += int(occ_created)
                    report.add(
                        source.name,
                        created=int(created),
                        updated=int(not created),
                        occurrences=int(occ_created),
                    )
                except Exception as exc:  # one bad legacy row must not stop the run
                    report.add(source.name, error=exc)
                    report.skipped += 1
    return report


@dataclass
class RollbackReport:
    dry_run: bool = False
    scans: int = 0
    occurrences: int = 0
    findings_deleted: int = 0
    findings_kept_triaged: int = 0
    findings_kept_shared: int = 0
    assets_deleted: int = 0

    def as_dict(self):
        return {
            "dry_run": self.dry_run,
            "scans": self.scans,
            "occurrences": self.occurrences,
            "findings_deleted": self.findings_deleted,
            "findings_kept_triaged": self.findings_kept_triaged,
            "findings_kept_shared": self.findings_kept_shared,
            "assets_deleted": self.assets_deleted,
        }


def _is_triaged(finding):
    return bool(
        finding.status_history.exists()
        or finding.notes.exists()
        or finding.assignee_id
        or finding.risk_accepted_by_id
    )


def rollback_backfill(organization, *, sources=None, dry_run=False):
    """Undo ``run_backfill`` for one organization.

    Removes the backfill scans and their occurrences, then removes findings
    that exist only because of the backfill. Findings that have since been
    triaged (status history, notes, assignee, risk acceptance) or that are also
    observed by a non-backfill scan are kept, as are assets that were not
    created by the backfill. Legacy tables are never touched.
    """
    report = RollbackReport(dry_run=dry_run)
    scans = Scan.objects.for_organization(organization).filter(
        importer_name="legacy-backfill"
    )
    if sources:
        scans = scans.filter(scanner__in=sources)
    scan_ids = list(scans.values_list("pk", flat=True))
    report.scans = len(scan_ids)
    if not scan_ids:
        return report

    occurrences = FindingOccurrence.objects.for_organization(organization).filter(
        scan_id__in=scan_ids
    )
    report.occurrences = occurrences.count()
    finding_ids = set(occurrences.values_list("finding_id", flat=True))
    asset_ids = set(scans.values_list("asset_id", flat=True))

    candidates = list(
        Finding.objects.for_organization(organization)
        .filter(pk__in=finding_ids)
        .annotate(
            remaining=Count("occurrences", filter=~Q(occurrences__scan_id__in=scan_ids))
        )
    )
    deletable = []
    for finding in candidates:
        asset_ids.add(finding.asset_id)
        if finding.remaining > 0 or not (finding.metadata or {}).get("legacy_source"):
            report.findings_kept_shared += 1
        elif _is_triaged(finding):
            report.findings_kept_triaged += 1
        else:
            deletable.append(finding.pk)
    report.findings_deleted = len(deletable)

    def _orphan_backfill_assets(pending_finding_ids):
        orphans = []
        for asset in Asset.objects.for_organization(organization).filter(
            pk__in=asset_ids
        ):
            if not (asset.metadata or {}).get("legacy_source"):
                continue
            has_findings = (
                Finding.objects.filter(asset=asset)
                .exclude(pk__in=pending_finding_ids)
                .exists()
            )
            has_other_scans = Scan.objects.filter(asset=asset).exclude(
                pk__in=scan_ids
            ).exists()
            if not has_findings and not has_other_scans:
                orphans.append(asset.pk)
        return orphans

    if dry_run:
        report.assets_deleted = len(_orphan_backfill_assets(deletable))
        return report

    with transaction.atomic():
        scans.delete()  # cascades to the backfill occurrences
        Finding.objects.for_organization(organization).filter(pk__in=deletable).delete()
        orphan_assets = _orphan_backfill_assets([])
        Asset.objects.for_organization(organization).filter(pk__in=orphan_assets).delete()
        report.assets_deleted = len(orphan_assets)
    return report
