"""Case retention policy enforcement and secure deletion service."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import secure_delete_file
from app.core.security import ensure_utc
from app.models.case import Case
from app.models.event import Event
from app.models.evidence import EvidenceFile
from app.models.finding import Finding
from app.models.organization import Organization
from app.services.custody import append_custody_entry


def compute_case_expiry(retention_days: int, from_dt: datetime | None = None) -> datetime:
    """Compute UTC expiration timestamp from retention days."""
    base = from_dt or datetime.now(UTC)
    return base + timedelta(days=max(1, retention_days))


def delete_case_now(
    db: Session,
    *,
    org_id: str,
    case: Case,
    actor_id: str | None,
    actor_email: str,
    reason: str = "manual_delete",
) -> None:
    """Securely wipe encrypted evidence files, delete case data, and log to custody chain."""
    settings = get_settings()
    case_id = case.id
    case_title = case.title

    evidences = list(
        db.execute(
            select(EvidenceFile).where(
                EvidenceFile.case_id == case_id, EvidenceFile.org_id == org_id
            )
        )
        .scalars()
        .all()
    )
    evidence_hashes = [ev.sha256_hex for ev in evidences]

    for ev in evidences:
        blob_path = (settings.EVIDENCE_STORAGE_DIR / ev.storage_relpath).resolve()
        secure_delete_file(blob_path)

    case_dir = (settings.EVIDENCE_STORAGE_DIR / case_id).resolve()
    if case_dir.exists() and case_dir.is_dir():
        try:
            case_dir.rmdir()
        except OSError:
            pass

    db.execute(delete(Event).where(Event.case_id == case_id, Event.org_id == org_id))
    db.execute(delete(Finding).where(Finding.case_id == case_id, Finding.org_id == org_id))
    db.execute(
        delete(EvidenceFile).where(
            EvidenceFile.case_id == case_id, EvidenceFile.org_id == org_id
        )
    )
    db.delete(case)
    db.flush()

    action = "retention_purge" if reason == "retention_expired" else "delete"
    append_custody_entry(
        db,
        org_id=org_id,
        action=action,
        actor_id=actor_id,
        actor_email=actor_email,
        case_id=case_id,
        details={
            "case_title": case_title,
            "reason": reason,
            "wiped_evidence_count": len(evidences),
            "wiped_sha256_hashes": evidence_hashes,
        },
    )


def purge_expired_cases(
    db: Session,
    *,
    org_id: str | None = None,
    now: datetime | None = None,
) -> int:
    """Purge all cases whose expires_at timestamp has passed."""
    current = ensure_utc(now or datetime.now(UTC))
    stmt = select(Case).where(Case.expires_at.is_not(None))
    if org_id:
        stmt = stmt.where(Case.org_id == org_id)

    candidates = list(db.execute(stmt).scalars().all())
    purged = 0
    for case in candidates:
        exp = ensure_utc(case.expires_at)
        if exp is not None and current is not None and exp <= current:
            delete_case_now(
                db,
                org_id=case.org_id,
                case=case,
                actor_id=None,
                actor_email="retention-scheduler",
                reason="retention_expired",
            )
            purged += 1
    return purged


def update_org_retention(
    db: Session,
    *,
    org: Organization,
    retention_days: int,
    actor_id: str,
    actor_email: str,
) -> None:
    """Update organization retention window and recalculate open cases' expiry dates."""
    org.retention_days = max(1, retention_days)
    cases = list(db.execute(select(Case).where(Case.org_id == org.id)).scalars().all())
    for c in cases:
        created = ensure_utc(c.created_at) or datetime.now(UTC)
        c.expires_at = compute_case_expiry(org.retention_days, created)

    append_custody_entry(
        db,
        org_id=org.id,
        action="retention_policy_update",
        actor_id=actor_id,
        actor_email=actor_email,
        details={"retention_days": org.retention_days},
    )
