"""Tests for AES-256-GCM encryption, SHA-256 verification, and custody chain tamper detection."""

from __future__ import annotations

import os

import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import (
    compute_sha256,
    decrypt_evidence,
    encrypt_evidence,
    generate_data_key,
    unwrap_data_key,
    wrap_data_key,
)
from app.models.custody_log import CustodyLog
from app.models.organization import Organization
from app.services.case_pipeline import create_case_record
from app.services.custody import append_custody_entry, verify_custody_chain
from app.services.ingest import store_encrypted_evidence, verify_evidence_integrity


def test_crypto_round_trip_and_wrong_key() -> None:
    master = os.urandom(32)
    wrong_master = os.urandom(32)
    dek = generate_data_key()
    wrapped = wrap_data_key(dek, master)
    assert unwrap_data_key(wrapped, master) == dek

    with pytest.raises(InvalidTag):
        unwrap_data_key(wrapped, wrong_master)

    plaintext = b"Nov 20 10:02:01 host sshd[123]: Failed password for root from 1.2.3.4\n"
    blob = encrypt_evidence(plaintext, dek, aad=b"org:case:ev")
    assert plaintext not in blob
    assert decrypt_evidence(blob, dek, aad=b"org:case:ev") == plaintext

    with pytest.raises(InvalidTag):
        decrypt_evidence(blob, dek, aad=b"wrong-aad")


def test_evidence_tamper_byte_detection(db_session: Session) -> None:
    org = Organization(name="Forensic Lab")
    db_session.add(org)
    db_session.flush()

    case = create_case_record(
        db_session, org=org, actor_id=None, actor_email="lead@lab.in", title="Tamper Test"
    )
    raw = b"2026-11-20T10:00:00Z srv sshd[1]: Accepted publickey for ops from 10.0.0.5 port 22 ssh2\n"
    ev = store_encrypted_evidence(
        db_session,
        org=org,
        case=case,
        actor_id=None,
        actor_email="lead@lab.in",
        filename="auth.log",
        raw_bytes=raw,
    )
    db_session.commit()

    # Plaintext must never exist on disk
    blob_path = (get_settings().EVIDENCE_STORAGE_DIR / ev.storage_relpath).resolve()
    assert blob_path.exists()
    assert b"Accepted publickey" not in blob_path.read_bytes()
    assert ev.sha256_hex == compute_sha256(raw)

    ok, _ = verify_evidence_integrity(
        db_session, case=case, evidence=ev, actor_id=None, actor_email="lead@lab.in"
    )
    assert ok is True
    assert ev.integrity_status == "verified"

    # Flip one byte in the encrypted file on disk
    data = bytearray(blob_path.read_bytes())
    data[-10] ^= 0xFF
    blob_path.write_bytes(bytes(data))

    ok_after, msg = verify_evidence_integrity(
        db_session, case=case, evidence=ev, actor_id=None, actor_email="lead@lab.in"
    )
    assert ok_after is False
    assert ev.integrity_status == "tampered"
    assert "authentication failed" in msg.lower() or "altered" in msg.lower()


def test_custody_chain_tamper_detection(db_session: Session) -> None:
    org = Organization(name="Chain Org")
    db_session.add(org)
    db_session.flush()

    for action in ("register", "login", "case_create", "upload", "analyze"):
        append_custody_entry(
            db_session,
            org_id=org.id,
            action=action,
            actor_id="u1",
            actor_email="analyst@chain.in",
            details={"step": action},
        )
    db_session.commit()

    ver = verify_custody_chain(db_session, org.id)
    assert ver.verified is True
    assert ver.total_entries == 5
    assert ver.broken_at_seq is None

    # Tamper with entry #3's action directly in the database
    row3 = db_session.execute(
        select(CustodyLog).where(CustodyLog.org_id == org.id, CustodyLog.seq == 3)
    ).scalar_one()
    row3.action = "tampered_action"
    db_session.commit()

    broken = verify_custody_chain(db_session, org.id)
    assert broken.verified is False
    assert broken.broken_at_seq == 3
    assert "tampered at entry #3" in (broken.reason or "").lower()
