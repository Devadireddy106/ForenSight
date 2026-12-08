"""Case management, evidence upload, analysis, custody verification, and PDF report routes."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    get_org_case_or_404,
    require_auth,
    require_csrf,
    require_roles,
)
from app.core.database import get_db
from app.core.plans import get_plan_spec
from app.models.case import Case
from app.models.event import Event
from app.models.evidence import EvidenceFile
from app.models.finding import Finding
from app.services.case_pipeline import QuotaExceededError, analyze_case, create_case_record
from app.services.custody import (
    append_custody_entry,
    get_case_custody_entries,
    verify_custody_chain,
)
from app.services.demo import load_demo_case
from app.services.detection import DetectedFinding, EventRecord, deserialize_meta
from app.services.ingest import (
    EvidenceValidationError,
    read_upload_bounded,
    store_encrypted_evidence,
    verify_all_case_evidence,
)
from app.services.privacy import mask_ip, mask_text_pii, mask_username
from app.services.reporting import generate_incident_pdf
from app.services.retention import delete_case_now
from app.services.timeline import build_case_analytics, build_collapsed_timeline

router = APIRouter(prefix="/api/cases", tags=["cases"])


def _wants_html(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return "text/html" in accept and "application/json" not in accept


@router.get("")
def list_cases(
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    """List cases belonging strictly to the authenticated organization."""
    rows = list(
        db.execute(
            select(Case)
            .where(Case.org_id == ctx.org.id)
            .order_by(Case.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": c.id,
            "title": c.title,
            "status": c.status,
            "is_demo": c.is_demo,
            "client_workspace": c.client_workspace,
            "created_at": c.created_at.isoformat(),
        }
        for c in rows
    ]


@router.post("")
def create_case(
    request: Request,
    title: str = Form(...),
    description: str = Form(""),
    client_workspace: str = Form(""),
    ctx: AuthContext = Depends(require_roles("admin", "analyst")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Create a new forensic investigation case."""
    if not title.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Case title is required.",
        )
    try:
        case = create_case_record(
            db,
            org=ctx.org,
            actor_id=ctx.user.id,
            actor_email=ctx.user.email,
            title=title,
            description=description,
            client_workspace=client_workspace or None,
        )
    except QuotaExceededError as exc:
        raise HTTPException(status_code=status.HTTP_402_PAYMENT_REQUIRED, detail=str(exc)) from exc

    db.commit()
    if _wants_html(request):
        return RedirectResponse(url=f"/cases/{case.id}", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(
        content={"id": case.id, "title": case.title, "status": case.status},
        status_code=status.HTTP_201_CREATED,
    )


@router.post("/demo")
def create_demo_case(
    request: Request,
    ctx: AuthContext = Depends(require_roles("admin", "analyst")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Create and analyze a synthetic multi-vector demo case in one click."""
    case = load_demo_case(
        db,
        org=ctx.org,
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    db.commit()
    if _wants_html(request):
        return RedirectResponse(url=f"/cases/{case.id}", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(
        content={"id": case.id, "title": case.title, "status": case.status},
        status_code=status.HTTP_201_CREATED,
    )


@router.get("/{case_id}")
def get_case_detail(
    case_id: str,
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Return case metadata, evidence hashes, findings, and custody status."""
    case = get_org_case_or_404(db, ctx.org.id, case_id)
    append_custody_entry(
        db,
        org_id=ctx.org.id,
        action="view",
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
        case_id=case.id,
        details={"via": "api"},
    )
    db.commit()

    evidences = list(
        db.execute(
            select(EvidenceFile).where(
                EvidenceFile.case_id == case.id, EvidenceFile.org_id == ctx.org.id
            )
        )
        .scalars()
        .all()
    )
    findings = list(
        db.execute(
            select(Finding).where(Finding.case_id == case.id, Finding.org_id == ctx.org.id)
        )
        .scalars()
        .all()
    )
    custody = verify_custody_chain(db, ctx.org.id)
    return {
        "id": case.id,
        "title": case.title,
        "status": case.status,
        "mask_pii_default": case.mask_pii_default,
        "custody_verified": custody.verified,
        "custody_broken_at_seq": custody.broken_at_seq,
        "evidence": [
            {
                "id": e.id,
                "filename": e.original_filename,
                "sha256": e.sha256_hex,
                "integrity_status": e.integrity_status,
                "size_bytes": e.size_bytes,
            }
            for e in evidences
        ],
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "attack_technique_id": f.attack_technique_id,
                "confidence": f.confidence,
                "is_ml_anomaly": f.is_ml_anomaly,
            }
            for f in findings
        ],
    }


@router.post("/{case_id}/upload")
async def upload_evidence(
    request: Request,
    case_id: str,
    file: UploadFile = File(...),
    auto_analyze: str = Form("true"),
    ctx: AuthContext = Depends(require_roles("admin", "analyst")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Validate, hash, encrypt at rest, and ingest a log/email evidence file."""
    case = get_org_case_or_404(db, ctx.org.id, case_id)
    plan = get_plan_spec(ctx.org.plan_tier)
    max_bytes = plan.max_upload_mb * 1024 * 1024

    try:
        raw_bytes = await read_upload_bounded(file, max_bytes=max_bytes)
        evidence = store_encrypted_evidence(
            db,
            org=ctx.org,
            case=case,
            actor_id=ctx.user.id,
            actor_email=ctx.user.email,
            filename=file.filename or "evidence.log",
            raw_bytes=raw_bytes,
        )
    except EvidenceValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if auto_analyze.lower() in {"true", "1", "yes", "on"}:
        analyze_case(db, case=case, actor_id=ctx.user.id, actor_email=ctx.user.email)

    db.commit()
    if _wants_html(request):
        return RedirectResponse(url=f"/cases/{case.id}", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(
        content={
            "evidence_id": evidence.id,
            "filename": evidence.original_filename,
            "sha256": evidence.sha256_hex,
            "integrity_status": evidence.integrity_status,
        },
        status_code=status.HTTP_201_CREATED,
    )


@router.post("/{case_id}/analyze")
def trigger_analysis(
    request: Request,
    case_id: str,
    ctx: AuthContext = Depends(require_roles("admin", "analyst")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Run parsers and all rule + ML detectors on the case's encrypted evidence."""
    case = get_org_case_or_404(db, ctx.org.id, case_id)
    events, findings = analyze_case(
        db, case=case, actor_id=ctx.user.id, actor_email=ctx.user.email
    )
    db.commit()
    if _wants_html(request):
        return RedirectResponse(url=f"/cases/{case.id}", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(
        content={"events_parsed": len(events), "findings_count": len(findings)}
    )


@router.post("/{case_id}/verify")
def verify_case_integrity(
    request: Request,
    case_id: str,
    ctx: AuthContext = Depends(require_auth),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Verify both the org hash-chained custody log and every encrypted evidence file."""
    case = get_org_case_or_404(db, ctx.org.id, case_id)
    ev_summary = verify_all_case_evidence(
        db, case=case, actor_id=ctx.user.id, actor_email=ctx.user.email
    )
    db.commit()
    custody = verify_custody_chain(db, ctx.org.id)

    if _wants_html(request):
        return RedirectResponse(url=f"/cases/{case.id}", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(
        content={
            "custody_verified": custody.verified,
            "custody_broken_at_seq": custody.broken_at_seq,
            "custody_reason": custody.reason,
            "evidence_all_verified": ev_summary["all_verified"],
            "evidence_items": ev_summary["items"],
        }
    )


@router.post("/{case_id}/toggle-mask")
def toggle_pii_masking(
    request: Request,
    case_id: str,
    ctx: AuthContext = Depends(require_roles("admin", "analyst")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Toggle default PII masking state for the case view."""
    case = get_org_case_or_404(db, ctx.org.id, case_id)
    case.mask_pii_default = not case.mask_pii_default
    db.commit()
    if _wants_html(request):
        return RedirectResponse(url=f"/cases/{case.id}", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(content={"mask_pii_default": case.mask_pii_default})


@router.get("/{case_id}/findings/{finding_id}/events")
def get_finding_events(
    case_id: str,
    finding_id: str,
    mask: bool = Query(True),
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> list[dict[str, object]]:
    """Return underlying normalized events for finding drill-down."""
    case = get_org_case_or_404(db, ctx.org.id, case_id)
    finding = db.execute(
        select(Finding).where(
            Finding.id == finding_id, Finding.case_id == case.id, Finding.org_id == ctx.org.id
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    ev_ids = [int(i) for i in json.loads(finding.evidence_event_ids_json or "[]")][:50]
    if not ev_ids:
        return []

    rows = list(
        db.execute(
            select(Event)
            .where(Event.case_id == case.id, Event.org_id == ctx.org.id, Event.id.in_(ev_ids))
            .order_by(Event.timestamp.asc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "timestamp": r.timestamp.isoformat(),
            "source": r.source,
            "host": r.host,
            "user": mask_username(r.user) if mask else r.user,
            "src_ip": mask_ip(r.src_ip) if mask else r.src_ip,
            "action": r.action,
            "status": r.status,
            "raw_ref": mask_text_pii(r.raw_ref) if mask else r.raw_ref,
        }
        for r in rows
    ]


@router.get("/{case_id}/report.pdf")
def download_pdf_report(
    case_id: str,
    mask: bool = Query(True),
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> Response:
    """Generate and stream the PDF incident report, logging export in custody chain."""
    case = get_org_case_or_404(db, ctx.org.id, case_id)
    evidences = list(
        db.execute(
            select(EvidenceFile).where(
                EvidenceFile.case_id == case.id, EvidenceFile.org_id == ctx.org.id
            )
        )
        .scalars()
        .all()
    )
    findings = list(
        db.execute(
            select(Finding).where(Finding.case_id == case.id, Finding.org_id == ctx.org.id)
        )
        .scalars()
        .all()
    )
    db_events = list(
        db.execute(
            select(Event)
            .where(Event.case_id == case.id, Event.org_id == ctx.org.id)
            .order_by(Event.timestamp.asc())
        )
        .scalars()
        .all()
    )

    event_records = [
        EventRecord(
            id=e.id,
            timestamp=e.timestamp.replace(tzinfo=UTC) if e.timestamp.tzinfo is None else e.timestamp,
            source=e.source,
            host=e.host,
            user=e.user,
            src_ip=e.src_ip,
            action=e.action,
            status=e.status,
            raw_ref=e.raw_ref,
            meta=deserialize_meta(e.meta_json),
        )
        for e in db_events
    ]
    detected_views = [
        DetectedFinding(
            detector_id=f.detector_id,
            title=f.title,
            severity=f.severity,
            confidence=f.confidence,
            attack_technique_id=f.attack_technique_id,
            attack_tactic=f.attack_tactic,
            plain_english_explanation=f.plain_english_explanation,
            recommendation=f.recommendation,
            evidence_event_ids=json.loads(f.evidence_event_ids_json or "[]"),
            is_ml_anomaly=f.is_ml_anomaly,
            first_seen=f.first_seen,
            last_seen=f.last_seen,
        )
        for f in findings
    ]

    timeline = build_collapsed_timeline(event_records, detected_views, mask_pii=mask)
    analytics = build_case_analytics(event_records, detected_views, mask_pii=mask)

    append_custody_entry(
        db,
        org_id=ctx.org.id,
        action="export",
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
        case_id=case.id,
        details={"format": "pdf", "mask_pii": mask},
    )
    db.commit()

    custody_ver = verify_custody_chain(db, ctx.org.id)
    custody_entries = get_case_custody_entries(db, ctx.org.id, case.id, limit=25)

    pdf_bytes = generate_incident_pdf(
        org=ctx.org,
        case=case,
        generated_by_email=ctx.user.email,
        evidences=evidences,
        findings=findings,
        timeline=timeline,
        custody_verification=custody_ver,
        custody_entries=custody_entries,
        analytics=analytics,
        mask_pii=mask,
    )

    stamp = datetime.now(UTC).strftime("%Y%m%d")
    suffix = "masked" if mask else "unmasked"
    fname = f"ForenSight_Report_{case.id[:8]}_{stamp}_{suffix}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/{case_id}/delete")
def delete_case_route(
    request: Request,
    case_id: str,
    ctx: AuthContext = Depends(require_roles("admin", "analyst")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Securely delete a case now and record the deletion in the custody chain."""
    case = get_org_case_or_404(db, ctx.org.id, case_id)
    delete_case_now(
        db,
        org_id=ctx.org.id,
        case=case,
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
        reason="manual_delete",
    )
    db.commit()
    if _wants_html(request):
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(content={"status": "deleted", "case_id": case_id})
