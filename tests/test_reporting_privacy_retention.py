"""Tests for demo case flow, PDF generation, PII masking, and retention deletion."""

from __future__ import annotations

import base64
import re
import zlib
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.case import Case
from app.models.custody_log import CustodyLog
from app.models.evidence import EvidenceFile
from app.services.custody import verify_custody_chain
from app.services.privacy import mask_email, mask_ip, mask_text_pii
from app.services.retention import purge_expired_cases


def _extract_pdf_text_for_test(pdf_bytes: bytes) -> str:
    """Decompress ReportLab ASCII85+FlateDecode PDF streams to inspect rendered text in tests."""
    chunks: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", pdf_bytes, re.DOTALL):
        raw_stream = match.group(1).strip()
        if raw_stream.endswith(b"~>"):
            raw_stream = raw_stream[:-2]
        for candidate in (raw_stream,):
            try:
                a85 = base64.a85decode(candidate)
                decompressed = zlib.decompress(a85)
                chunks.append(decompressed.decode("latin-1", errors="ignore"))
                continue
            except (ValueError, zlib.error):
                chunks.append("")
            try:
                decompressed = zlib.decompress(candidate)
                chunks.append(decompressed.decode("latin-1", errors="ignore"))
                continue
            except zlib.error:
                chunks.append(candidate.decode("latin-1", errors="ignore"))
    return "\n".join(chunks)


def test_pii_masking_helpers() -> None:
    assert mask_ip("192.168.10.44") == "192.168.x.x"
    assert mask_email("ananya@acme.in") == "a***@acme.in"
    masked = mask_text_pii("Login from 185.220.101.4 by finance@acme-india.example")
    assert "185.220.101.4" not in masked
    assert "185.220.x.x" in masked
    assert "finance@acme-india.example" not in masked
    assert "f***@acme-india.example" in masked


def test_demo_case_pdf_masking_watermark_and_retention_purge(
    client: TestClient, db_session: Session
) -> None:
    reg = client.post(
        "/api/auth/register",
        data={
            "org_name": "Acme India SME",
            "full_name": "Dev Analyst",
            "email": "analyst@acme.in",
            "password": "StrongPassword!1",
        },
        headers={"Accept": "application/json"},
    )
    assert reg.status_code == 201
    org_id = reg.json()["org_id"]
    csrf = client.cookies.get("forensight_csrf") or ""

    # 1-click Demo Case
    demo_resp = client.post(
        "/api/cases/demo",
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert demo_resp.status_code == 201
    case_id = demo_resp.json()["id"]

    # Verify custody + evidence
    ver_resp = client.post(
        f"/api/cases/{case_id}/verify",
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert ver_resp.status_code == 200
    assert ver_resp.json()["custody_verified"] is True
    assert ver_resp.json()["evidence_all_verified"] is True

    # Download Masked PDF (default)
    pdf_masked_resp = client.get(f"/api/cases/{case_id}/report.pdf?mask=true")
    assert pdf_masked_resp.status_code == 200
    assert pdf_masked_resp.headers["content-type"] == "application/pdf"
    assert pdf_masked_resp.content.startswith(b"%PDF-")

    pdf_text = _extract_pdf_text_for_test(pdf_masked_resp.content)
    assert "FORENSIGHT FREE TIER" in pdf_text
    assert "Section 63" in pdf_text
    assert "CERT-In" in pdf_text
    # Raw attacker IP and raw emails must NOT appear in masked PDF
    assert "185.220.101.4" not in pdf_text
    assert "finance@acme-india.example" not in pdf_text
    assert "analyst@acme.in" not in pdf_text

    # Switch to MSP white-label plan and verify watermark removed + custom brand applied
    plan_resp = client.post(
        "/api/admin/plan",
        data={
            "plan_tier": "msp",
            "white_label_name": "Vajra DFIR MSP",
            "white_label_tagline": "Managed Incident Response",
        },
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert plan_resp.status_code == 200
    pdf_msp = client.get(f"/api/cases/{case_id}/report.pdf?mask=false")
    msp_text = _extract_pdf_text_for_test(pdf_msp.content)
    assert "FORENSIGHT FREE TIER" not in msp_text
    assert "Vajra DFIR MSP" in msp_text
    assert "185.220.101.4" in msp_text

    # Test retention expiry purge
    ev_files = db_session.execute(
        select(EvidenceFile).where(EvidenceFile.case_id == case_id)
    ).scalars().all()
    blob_paths = [
        (get_settings().EVIDENCE_STORAGE_DIR / e.storage_relpath).resolve() for e in ev_files
    ]
    assert all(p.exists() for p in blob_paths)

    case_obj = db_session.execute(select(Case).where(Case.id == case_id)).scalar_one()
    case_obj.expires_at = datetime.now(UTC) - timedelta(days=1)
    db_session.commit()

    purged = purge_expired_cases(db_session, org_id=org_id)
    db_session.commit()
    assert purged == 1
    assert all(not p.exists() for p in blob_paths)
    assert db_session.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none() is None

    # Custody chain must remain verified and contain retention_purge action
    cust_ver = verify_custody_chain(db_session, org_id)
    assert cust_ver.verified is True
    actions = {
        r.action
        for r in db_session.execute(
            select(CustodyLog).where(CustodyLog.org_id == org_id)
        ).scalars()
    }
    assert "export" in actions
    assert "retention_purge" in actions


def test_ui_pages_security_headers_and_tamper_badge(
    client: TestClient, db_session: Session
) -> None:
    landing = client.get("/")
    assert landing.status_code == 200
    assert landing.headers["x-frame-options"] == "DENY"
    assert landing.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in landing.headers["content-security-policy"]
    assert client.get("/health").json()["status"] == "ok"

    reg = client.post(
        "/api/auth/register",
        data={
            "org_name": "UI Tamper Org",
            "full_name": "UI Admin",
            "email": "ui@tamper.in",
            "password": "StrongPassword!1",
        },
        headers={"Accept": "application/json"},
    )
    org_id = reg.json()["org_id"]
    csrf = client.cookies.get("forensight_csrf") or ""

    demo = client.post(
        "/api/cases/demo",
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    case_id = demo.json()["id"]

    dash_html = client.get("/dashboard").text
    assert "Custody Chain: Verified" in dash_html
    case_html = client.get(f"/cases/{case_id}").text
    assert "Custody Chain: Verified" in case_html
    assert client.get("/admin").status_code == 200

    # Tamper with custody row #2 in DB and verify UI surfaces "Broken at Entry #2"
    row2 = db_session.execute(
        select(CustodyLog).where(CustodyLog.org_id == org_id, CustodyLog.seq == 2)
    ).scalar_one()
    row2.actor_email = "forged@attacker.example"
    db_session.commit()

    broken_html = client.get(f"/cases/{case_id}").text
    assert "Custody Broken at Entry #2" in broken_html


def test_delete_case_now_and_upload_size_limit(client: TestClient, db_session: Session, monkeypatch) -> None:
    reg = client.post(
        "/api/auth/register",
        data={
            "org_name": "Delete & Limit Corp",
            "full_name": "Admin",
            "email": "admin@deletelimit.in",
            "password": "StrongPassword!1",
        },
        headers={"Accept": "application/json"},
    )
    assert reg.status_code == 201
    org_id = reg.json()["org_id"]
    csrf = client.cookies.get("forensight_csrf") or ""

    # Create demo case and confirm encrypted files exist on disk
    demo = client.post(
        "/api/cases/demo",
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert demo.status_code == 201
    case_id = demo.json()["id"]
    blobs = [
        (get_settings().EVIDENCE_STORAGE_DIR / e.storage_relpath).resolve()
        for e in db_session.execute(select(EvidenceFile).where(EvidenceFile.case_id == case_id)).scalars().all()
    ]
    assert len(blobs) == 4 and all(p.exists() for p in blobs)

    # Delete case now via API
    del_resp = client.post(
        f"/api/cases/{case_id}/delete",
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert del_resp.status_code == 200
    assert all(not p.exists() for p in blobs)
    assert db_session.execute(select(Case).where(Case.id == case_id)).scalar_one_or_none() is None

    ver = verify_custody_chain(db_session, org_id)
    assert ver.verified is True
    actions = {
        r.action
        for r in db_session.execute(select(CustodyLog).where(CustodyLog.org_id == org_id)).scalars()
    }
    assert "delete" in actions

    # Oversized upload (> 20 MB free tier cap) rejected
    c2 = client.post(
        "/api/cases",
        data={"title": "Upload Cap Test"},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert c2.status_code == 201
    c2_id = c2.json()["id"]

    oversized = b"A" * (21 * 1024 * 1024)
    up_resp = client.post(
        f"/api/cases/{c2_id}/upload",
        files={"file": ("huge.log", oversized, "text/plain")},
        headers={"Accept": "application/json", "X-CSRF-Token": csrf},
    )
    assert up_resp.status_code == 400
    assert "exceeds" in up_resp.json()["detail"].lower()

