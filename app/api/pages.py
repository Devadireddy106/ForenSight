"""HTML page routes rendered with Jinja2 + HTMX."""

from __future__ import annotations

import json
from datetime import UTC
from pathlib import Path

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import (
    AuthContext,
    get_optional_auth,
    get_org_case_or_404,
    require_page_auth,
)
from app.core.config import get_settings
from app.core.database import get_db
from app.core.plans import PLANS, get_plan_spec
from app.models.case import Case
from app.models.custody_log import CustodyLog
from app.models.event import Event
from app.models.evidence import EvidenceFile
from app.models.finding import Finding
from app.models.user import User
from app.services.case_pipeline import count_org_cases_this_month
from app.services.custody import (
    append_custody_entry,
    get_case_custody_entries,
    verify_custody_chain,
)
from app.services.detection import DetectedFinding, EventRecord, deserialize_meta
from app.services.legal import get_relevant_legal_provisions
from app.services.privacy import mask_text_pii
from app.services.timeline import build_case_analytics, build_collapsed_timeline

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))

router = APIRouter(tags=["pages"])


@router.get("/health")
def health_check() -> dict[str, str]:
    """Container and readiness healthcheck endpoint."""
    return {"status": "ok", "app": "ForenSight"}


@router.get("/", response_class=HTMLResponse)
def landing_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
) -> HTMLResponse:
    """Public single-page landing page with problem, workflow, privacy, pricing, and contact."""
    return templates.TemplateResponse(
        request,
        "landing.html",
        {
            "ctx": ctx,
            "plans": list(PLANS.values()),
        },
    )


@router.get("/login", response_class=HTMLResponse, response_model=None)
def login_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
) -> Response:
    """Render login page or redirect authenticated users to dashboard."""
    if ctx is not None:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(request, "login.html", {"ctx": None})


@router.get("/register", response_class=HTMLResponse, response_model=None)
def register_page(
    request: Request,
    ctx: AuthContext | None = Depends(get_optional_auth),
) -> Response:
    """Render organization + admin registration page."""
    if ctx is not None:
        return RedirectResponse(url="/dashboard", status_code=303)
    return templates.TemplateResponse(request, "register.html", {"ctx": None})


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    ctx: AuthContext = Depends(require_page_auth),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Authenticated workspace dashboard showing cases, quota usage, and custody health."""
    cases = list(
        db.execute(
            select(Case)
            .where(Case.org_id == ctx.org.id)
            .order_by(Case.created_at.desc())
        )
        .scalars()
        .all()
    )
    custody_ver = verify_custody_chain(db, ctx.org.id)
    plan = get_plan_spec(ctx.org.plan_tier)
    used_this_month = count_org_cases_this_month(db, ctx.org.id)
    settings = get_settings()

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "ctx": ctx,
            "cases": cases,
            "custody": custody_ver,
            "plan": plan,
            "used_this_month": used_this_month,
            "placeholder_key_warning": settings.is_using_placeholder_key,
        },
    )


@router.get("/cases/{case_id}", response_class=HTMLResponse)
def case_detail_page(
    request: Request,
    case_id: str,
    mask: bool | None = Query(None),
    ctx: AuthContext = Depends(require_page_auth),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Detailed forensic triage workspace for a single case."""
    case = get_org_case_or_404(db, ctx.org.id, case_id)
    mask_pii = case.mask_pii_default if mask is None else mask

    append_custody_entry(
        db,
        org_id=ctx.org.id,
        action="view",
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
        case_id=case.id,
        details={"via": "ui"},
    )
    db.commit()

    evidences = list(
        db.execute(
            select(EvidenceFile)
            .where(EvidenceFile.case_id == case.id, EvidenceFile.org_id == ctx.org.id)
            .order_by(EvidenceFile.uploaded_at.desc())
        )
        .scalars()
        .all()
    )
    findings = list(
        db.execute(
            select(Finding)
            .where(Finding.case_id == case.id, Finding.org_id == ctx.org.id)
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

    timeline = build_collapsed_timeline(event_records, detected_views, mask_pii=mask_pii)
    analytics = build_case_analytics(event_records, detected_views, mask_pii=mask_pii)
    custody_ver = verify_custody_chain(db, ctx.org.id)
    custody_entries = get_case_custody_entries(db, ctx.org.id, case.id, limit=40)
    evidence_tampered = any(ev.integrity_status != "verified" for ev in evidences)
    legal = get_relevant_legal_provisions([f.attack_technique_id for f in findings])

    display_findings = [
        {
            "id": f.id,
            "title": mask_text_pii(f.title) if mask_pii else f.title,
            "severity": f.severity,
            "confidence": int(f.confidence * 100),
            "attack_technique_id": f.attack_technique_id,
            "attack_tactic": f.attack_tactic,
            "is_ml_anomaly": f.is_ml_anomaly,
            "explanation": (
                mask_text_pii(f.plain_english_explanation)
                if mask_pii
                else f.plain_english_explanation
            ),
            "recommendation": (
                mask_text_pii(f.recommendation) if mask_pii else f.recommendation
            ),
            "event_count": f.event_count,
        }
        for f in findings
    ]

    return templates.TemplateResponse(
        request,
        "case_detail.html",
        {
            "ctx": ctx,
            "case": case,
            "evidences": evidences,
            "findings": display_findings,
            "timeline": timeline,
            "analytics": analytics,
            "custody": custody_ver,
            "custody_entries": custody_entries,
            "evidence_tampered": evidence_tampered,
            "legal": legal,
            "mask_pii": mask_pii,
            "plan": get_plan_spec(ctx.org.plan_tier),
        },
    )


@router.get("/admin", response_class=HTMLResponse)
def admin_page(
    request: Request,
    ctx: AuthContext = Depends(require_page_auth),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Organization settings: RBAC users, retention policy, plan usage, and full custody log."""
    users = list(
        db.execute(
            select(User).where(User.org_id == ctx.org.id).order_by(User.created_at.asc())
        )
        .scalars()
        .all()
    )
    custody_ver = verify_custody_chain(db, ctx.org.id)
    custody_logs = list(
        db.execute(
            select(CustodyLog)
            .where(CustodyLog.org_id == ctx.org.id)
            .order_by(CustodyLog.seq.desc())
            .limit(100)
        )
        .scalars()
        .all()
    )
    plan = get_plan_spec(ctx.org.plan_tier)
    used_this_month = count_org_cases_this_month(db, ctx.org.id)

    return templates.TemplateResponse(
        request,
        "admin.html",
        {
            "ctx": ctx,
            "users": users,
            "custody": custody_ver,
            "custody_logs": custody_logs,
            "plan": plan,
            "plans": list(PLANS.values()),
            "used_this_month": used_this_month,
        },
    )
