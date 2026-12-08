"""Admin routes: user invite, RBAC role changes, retention policy, plan stub, custody verify."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_auth, require_csrf, require_roles
from app.core.database import get_db
from app.core.plans import PLANS, PaymentProviderStub, get_plan_spec
from app.core.security import hash_password
from app.models.user import User
from app.services.custody import append_custody_entry, verify_custody_chain
from app.services.retention import purge_expired_cases, update_org_retention

router = APIRouter(prefix="/api/admin", tags=["admin"])

_VALID_ROLES = {"admin", "analyst", "viewer"}


def _wants_html(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return "text/html" in accept and "application/json" not in accept


@router.post("/invite")
def invite_user(
    request: Request,
    email: str = Form(...),
    full_name: str = Form(...),
    role: str = Form("analyst"),
    temp_password: str = Form(...),
    ctx: AuthContext = Depends(require_roles("admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Create/invite a new user inside the admin's organization."""
    if role not in _VALID_ROLES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role.")
    if len(temp_password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Temporary password must be at least 8 characters.",
        )

    norm_email = email.strip().lower()
    existing = db.execute(select(User).where(User.email == norm_email)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered.",
        )

    user = User(
        org_id=ctx.org.id,
        email=norm_email,
        full_name=full_name.strip()[:120] or "Team Member",
        password_hash=hash_password(temp_password),
        role=role,
        is_active=True,
    )
    db.add(user)
    db.flush()

    append_custody_entry(
        db,
        org_id=ctx.org.id,
        action="user_invite",
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
        details={"invited_email": user.email, "role": role},
    )
    db.commit()

    if _wants_html(request):
        return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(
        content={"user_id": user.id, "email": user.email, "role": user.role},
        status_code=status.HTTP_201_CREATED,
    )


@router.post("/users/{target_user_id}/role")
def change_user_role(
    request: Request,
    target_user_id: str,
    role: str = Form(...),
    ctx: AuthContext = Depends(require_roles("admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Change a team member's role within the same organization."""
    if role not in _VALID_ROLES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role.")

    target = db.execute(
        select(User).where(User.id == target_user_id, User.org_id == ctx.org.id)
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if target.role == "admin" and role != "admin":
        admin_count = len(
            db.execute(
                select(User.id).where(
                    User.org_id == ctx.org.id, User.role == "admin", User.is_active.is_(True)
                )
            ).all()
        )
        if admin_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote the last active admin of the organization.",
            )

    old_role = target.role
    target.role = role
    append_custody_entry(
        db,
        org_id=ctx.org.id,
        action="role_change",
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
        details={"target_email": target.email, "old_role": old_role, "new_role": role},
    )
    db.commit()

    if _wants_html(request):
        return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(content={"user_id": target.id, "role": target.role})


@router.post("/retention")
def set_retention_policy(
    request: Request,
    retention_days: int = Form(...),
    ctx: AuthContext = Depends(require_roles("admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Update per-organization retention window (bounded by plan max)."""
    plan = get_plan_spec(ctx.org.plan_tier)
    bounded = max(1, min(retention_days, plan.retention_days_max))
    update_org_retention(
        db,
        org=ctx.org,
        retention_days=bounded,
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    db.commit()

    if _wants_html(request):
        return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(content={"retention_days": ctx.org.retention_days})


@router.post("/retention/purge")
def run_retention_purge(
    request: Request,
    ctx: AuthContext = Depends(require_roles("admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Trigger immediate purge of expired cases for this organization."""
    purged = purge_expired_cases(db, org_id=ctx.org.id)
    db.commit()
    if _wants_html(request):
        return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(content={"purged_cases": purged})


@router.post("/plan")
def update_plan_or_branding(
    request: Request,
    plan_tier: str = Form(...),
    white_label_name: str = Form(""),
    white_label_tagline: str = Form(""),
    ctx: AuthContext = Depends(require_roles("admin")),
    _csrf: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Update organization plan tier (using offline stub) and MSP white-label branding."""
    if plan_tier not in PLANS:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown plan tier.")

    stub = PaymentProviderStub.create_checkout_intent(ctx.org.id, plan_tier)
    ctx.org.plan_tier = plan_tier
    if plan_tier == "per_case":
        ctx.org.extra_case_credits += 1
    ctx.org.white_label_name = white_label_name.strip()[:120] or None
    ctx.org.white_label_tagline = white_label_tagline.strip()[:200] or None

    append_custody_entry(
        db,
        org_id=ctx.org.id,
        action="plan_update",
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
        details={"plan_tier": plan_tier, "stub_status": stub["status"]},
    )
    db.commit()

    if _wants_html(request):
        return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)
    return JSONResponse(content={"plan_tier": ctx.org.plan_tier, "billing_stub": stub})


@router.get("/custody/verify")
def verify_org_custody(
    ctx: AuthContext = Depends(require_auth),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Verify the entire organization's hash-chained custody log."""
    res = verify_custody_chain(db, ctx.org.id)
    return {
        "verified": res.verified,
        "total_entries": res.total_entries,
        "broken_at_seq": res.broken_at_seq,
        "reason": res.reason,
        "head_hash": res.head_hash,
    }
