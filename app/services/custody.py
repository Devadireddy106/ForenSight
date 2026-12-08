"""Tamper-evident append-only hash-chained chain-of-custody service."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.custody_log import CustodyLog

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class CustodyVerificationResult:
    """Result of verifying an organization's hash-chained custody log."""

    verified: bool
    total_entries: int
    broken_at_seq: int | None
    reason: str | None
    head_hash: str


def build_canonical_payload(
    *,
    org_id: str,
    seq: int,
    timestamp_iso: str,
    actor_id: str | None,
    actor_email: str,
    action: str,
    case_id: str | None,
    evidence_id: str | None,
    details_json: str,
    prev_hash: str,
) -> str:
    """Serialize custody fields deterministically for SHA-256 chaining."""
    payload = {
        "org_id": org_id,
        "seq": seq,
        "timestamp_iso": timestamp_iso,
        "actor_id": actor_id or "",
        "actor_email": actor_email,
        "action": action,
        "case_id": case_id or "",
        "evidence_id": evidence_id or "",
        "details_json": details_json,
        "prev_hash": prev_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def compute_custody_hash(prev_hash: str, canonical_payload: str) -> str:
    """Compute SHA-256(prev_hash + canonical_payload)."""
    material = f"{prev_hash}{canonical_payload}".encode()
    return hashlib.sha256(material).hexdigest()


def append_custody_entry(
    db: Session,
    *,
    org_id: str,
    action: str,
    actor_id: str | None = None,
    actor_email: str = "system",
    case_id: str | None = None,
    evidence_id: str | None = None,
    details: dict[str, object] | None = None,
) -> CustodyLog:
    """Append a new hash-chained entry to the organization's custody ledger."""
    last_entry = db.execute(
        select(CustodyLog)
        .where(CustodyLog.org_id == org_id)
        .order_by(CustodyLog.seq.desc())
        .limit(1)
    ).scalar_one_or_none()

    if last_entry is None:
        next_seq = 1
        prev_hash = GENESIS_HASH
    else:
        next_seq = last_entry.seq + 1
        prev_hash = last_entry.entry_hash

    now = datetime.now(UTC)
    timestamp_iso = now.isoformat()
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))

    canonical = build_canonical_payload(
        org_id=org_id,
        seq=next_seq,
        timestamp_iso=timestamp_iso,
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        case_id=case_id,
        evidence_id=evidence_id,
        details_json=details_json,
        prev_hash=prev_hash,
    )
    entry_hash = compute_custody_hash(prev_hash, canonical)

    row = CustodyLog(
        org_id=org_id,
        seq=next_seq,
        case_id=case_id,
        evidence_id=evidence_id,
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        details_json=details_json,
        timestamp_iso=timestamp_iso,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=now,
    )
    db.add(row)
    db.flush()
    return row


def verify_custody_chain(db: Session, org_id: str) -> CustodyVerificationResult:
    """Walk every custody entry for an organization and verify sequence and SHA-256 chain."""
    rows = db.execute(
        select(CustodyLog)
        .where(CustodyLog.org_id == org_id)
        .order_by(CustodyLog.seq.asc(), CustodyLog.id.asc())
    ).scalars().all()

    if not rows:
        return CustodyVerificationResult(
            verified=True,
            total_entries=0,
            broken_at_seq=None,
            reason=None,
            head_hash=GENESIS_HASH,
        )

    expected_prev = GENESIS_HASH
    expected_seq = 1
    head_hash = GENESIS_HASH

    for row in rows:
        if row.seq != expected_seq:
            return CustodyVerificationResult(
                verified=False,
                total_entries=len(rows),
                broken_at_seq=expected_seq,
                reason=f"Sequence gap or mismatch: expected entry #{expected_seq}, found #{row.seq}.",
                head_hash=head_hash,
            )

        if row.prev_hash != expected_prev:
            return CustodyVerificationResult(
                verified=False,
                total_entries=len(rows),
                broken_at_seq=row.seq,
                reason=f"Previous hash link mismatch at entry #{row.seq}.",
                head_hash=head_hash,
            )

        canonical = build_canonical_payload(
            org_id=row.org_id,
            seq=row.seq,
            timestamp_iso=row.timestamp_iso,
            actor_id=row.actor_id,
            actor_email=row.actor_email,
            action=row.action,
            case_id=row.case_id,
            evidence_id=row.evidence_id,
            details_json=row.details_json,
            prev_hash=row.prev_hash,
        )
        recomputed = compute_custody_hash(row.prev_hash, canonical)
        if recomputed != row.entry_hash:
            return CustodyVerificationResult(
                verified=False,
                total_entries=len(rows),
                broken_at_seq=row.seq,
                reason=f"Entry digest tampered at entry #{row.seq} (hash mismatch).",
                head_hash=head_hash,
            )

        expected_prev = row.entry_hash
        head_hash = row.entry_hash
        expected_seq += 1

    return CustodyVerificationResult(
        verified=True,
        total_entries=len(rows),
        broken_at_seq=None,
        reason=None,
        head_hash=head_hash,
    )


def get_case_custody_entries(
    db: Session, org_id: str, case_id: str, limit: int = 200
) -> list[CustodyLog]:
    """Return custody log entries relevant to a specific case (plus org head context)."""
    return list(
        db.execute(
            select(CustodyLog)
            .where(CustodyLog.org_id == org_id, CustodyLog.case_id == case_id)
            .order_by(CustodyLog.seq.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )


def count_custody_entries(db: Session, org_id: str) -> int:
    """Count total custody entries for an organization."""
    return int(
        db.execute(
            select(func.count(CustodyLog.id)).where(CustodyLog.org_id == org_id)
        ).scalar_one()
    )
