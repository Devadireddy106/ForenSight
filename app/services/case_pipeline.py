"""Case creation, bulk event persistence, and analysis pipeline."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import generate_data_key, wrap_data_key
from app.core.plans import check_case_quota
from app.models.case import Case
from app.models.event import Event
from app.models.evidence import EvidenceFile
from app.models.finding import Finding
from app.models.organization import Organization
from app.services.custody import append_custody_entry
from app.services.detection import DetectedFinding, EventRecord, run_all_detectors
from app.services.ingest import decrypt_evidence_bytes
from app.services.parsers import NormalizedEvent, parse_evidence_bytes
from app.services.retention import compute_case_expiry


class QuotaExceededError(ValueError):
    """Raised when an organization exceeds its plan's monthly case quota."""


def count_org_cases_this_month(db: Session, org_id: str) -> int:
    """Count non-demo cases created in the current UTC month for quota checks."""
    now = datetime.now(UTC)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    rows = db.execute(
        select(Case.id).where(
            Case.org_id == org_id,
            Case.is_demo.is_(False),
            Case.created_at >= month_start,
        )
    ).all()
    return len(rows)


def create_case_record(
    db: Session,
    *,
    org: Organization,
    actor_id: str | None,
    actor_email: str,
    title: str,
    description: str = "",
    client_workspace: str | None = None,
    is_demo: bool = False,
) -> Case:
    """Create a new case with a fresh wrapped DEK and custody log entry."""
    if not is_demo:
        used = count_org_cases_this_month(db, org.id)
        ok, msg = check_case_quota(org.plan_tier, used, org.extra_case_credits)
        if not ok:
            raise QuotaExceededError(msg)

    settings = get_settings()
    dek = generate_data_key()
    wrapped_dek = wrap_data_key(dek, settings.master_key_bytes)
    now = datetime.now(UTC)

    case = Case(
        org_id=org.id,
        created_by_id=actor_id,
        title=title.strip()[:200],
        description=description.strip(),
        client_workspace=client_workspace.strip()[:120] if client_workspace else None,
        status="open",
        wrapped_dek=wrapped_dek,
        is_demo=is_demo,
        mask_pii_default=True,
        expires_at=compute_case_expiry(org.retention_days, now),
        created_at=now,
    )
    db.add(case)
    db.flush()

    append_custody_entry(
        db,
        org_id=org.id,
        action="case_create",
        actor_id=actor_id,
        actor_email=actor_email,
        case_id=case.id,
        details={"title": case.title, "is_demo": is_demo},
    )
    return case


def _bulk_insert_events(
    db: Session,
    *,
    case: Case,
    items: list[tuple[str, NormalizedEvent]],
) -> list[EventRecord]:
    """Bulk-insert normalized events in batches and return EventRecords with DB IDs."""
    if not items:
        return []

    records: list[EventRecord] = []
    batch_size = 2000

    for start in range(0, len(items), batch_size):
        chunk = items[start : start + batch_size]
        payloads = [
            {
                "case_id": case.id,
                "org_id": case.org_id,
                "evidence_id": ev_id,
                "timestamp": ev.timestamp,
                "source": ev.source,
                "host": ev.host,
                "user": ev.user,
                "src_ip": ev.src_ip,
                "action": ev.action,
                "status": ev.status,
                "raw_ref": ev.raw_ref,
                "meta_json": json.dumps(ev.meta, separators=(",", ":")) if ev.meta else "{}",
            }
            for ev_id, ev in chunk
        ]
        inserted_ids = list(
            db.execute(insert(Event).returning(Event.id), payloads).scalars().all()
        )
        for row_id, (_ev_id, ev) in zip(inserted_ids, chunk, strict=True):
            records.append(
                EventRecord(
                    id=int(row_id),
                    timestamp=ev.timestamp,
                    source=ev.source,
                    host=ev.host,
                    user=ev.user,
                    src_ip=ev.src_ip,
                    action=ev.action,
                    status=ev.status,
                    raw_ref=ev.raw_ref,
                    meta=ev.meta,
                )
            )
    return records


def analyze_case(
    db: Session,
    *,
    case: Case,
    actor_id: str | None,
    actor_email: str,
) -> tuple[list[EventRecord], list[DetectedFinding]]:
    """Decrypt case evidence, parse logs, persist events, run detectors, and log custody."""
    evidences = list(
        db.execute(
            select(EvidenceFile).where(
                EvidenceFile.case_id == case.id, EvidenceFile.org_id == case.org_id
            )
        )
        .scalars()
        .all()
    )

    db.execute(delete(Event).where(Event.case_id == case.id, Event.org_id == case.org_id))
    db.execute(delete(Finding).where(Finding.case_id == case.id, Finding.org_id == case.org_id))
    db.flush()

    all_parsed: list[tuple[str, NormalizedEvent]] = []
    for ev_file in evidences:
        raw_bytes = decrypt_evidence_bytes(case, ev_file)
        result = parse_evidence_bytes(ev_file.original_filename, raw_bytes)
        ev_file.parsed_count = result.parsed_count
        ev_file.skipped_count = result.skipped_count
        ev_file.parse_notes = (
            f"format={result.detected_format}"
            + (f"; {'; '.join(result.notes)}" if result.notes else "")
        )
        for norm_ev in result.events:
            all_parsed.append((ev_file.id, norm_ev))

    event_records = _bulk_insert_events(db, case=case, items=all_parsed)
    detected = run_all_detectors(event_records)

    for df in detected:
        finding = Finding(
            case_id=case.id,
            org_id=case.org_id,
            detector_id=df.detector_id,
            title=df.title[:200],
            severity=df.severity,
            confidence=df.confidence,
            attack_technique_id=df.attack_technique_id,
            attack_tactic=df.attack_tactic,
            is_ml_anomaly=df.is_ml_anomaly,
            plain_english_explanation=df.plain_english_explanation,
            recommendation=df.recommendation,
            evidence_event_ids_json=json.dumps(df.evidence_event_ids),
            event_count=len(df.evidence_event_ids),
            first_seen=df.first_seen,
            last_seen=df.last_seen,
        )
        db.add(finding)

    case.status = "analyzed"
    case.analyzed_at = datetime.now(UTC)
    db.flush()

    append_custody_entry(
        db,
        org_id=case.org_id,
        action="analyze",
        actor_id=actor_id,
        actor_email=actor_email,
        case_id=case.id,
        details={
            "evidence_count": len(evidences),
            "events_parsed": len(event_records),
            "findings_count": len(detected),
        },
    )
    return event_records, detected
