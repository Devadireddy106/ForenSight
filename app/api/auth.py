"""Authentication routes: register, login, logout with Argon2id, rate limits, and lockout."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_auth, require_csrf
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    compute_lockout_until,
    generate_token,
    hash_password,
    hash_session_token,
    is_account_locked,
    limiter,
    verify_password,
)
from app.models.organization import Organization
from app.models.user import User, UserSession
from app.services.custody import append_custody_entry

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _wants_html(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    return "text/html" in accept and "application/json" not in accept


def _issue_session_cookies(
    db: Session,
    response: Response,
    *,
    user: User,
) -> tuple[str, str]:
    settings = get_settings()
    raw_token = generate_token()
    csrf_token = generate_token()
    sess = UserSession(
        user_id=user.id,
        org_id=user.org_id,
        token_hash=hash_session_token(raw_token),
        csrf_token=csrf_token,
        expires_at=datetime.now(UTC) + timedelta(hours=settings.SESSION_TTL_HOURS),
    )
    db.add(sess)
    db.flush()

    max_age = settings.SESSION_TTL_HOURS * 3600
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
        max_age=max_age,
        path="/",
    )
    return raw_token, csrf_token


@router.post("/register")
@limiter.limit(lambda: get_settings().AUTH_RATE_LIMIT)
def register(
    request: Request,
    org_name: str = Form(...),
    full_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    """Register a new organization and its initial admin user."""
    norm_email = email.strip().lower()
    if "@" not in norm_email or "." not in norm_email.split("@", 1)[1]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a valid email address.",
        )
    if len(password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters.",
        )

    existing = db.execute(select(User).where(User.email == norm_email)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    settings = get_settings()
    org = Organization(
        name=org_name.strip()[:120] or "My Organization",
        plan_tier="free",
        retention_days=settings.DEFAULT_RETENTION_DAYS,
    )
    db.add(org)
    db.flush()

    user = User(
        org_id=org.id,
        email=norm_email,
        full_name=full_name.strip()[:120] or "Admin",
        password_hash=hash_password(password),
        role="admin",
        is_active=True,
    )
    db.add(user)
    db.flush()

    append_custody_entry(
        db,
        org_id=org.id,
        action="register",
        actor_id=user.id,
        actor_email=user.email,
        details={"org_name": org.name, "role": "admin"},
    )

    resp: Response = (
        RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        if _wants_html(request)
        else JSONResponse(
            content={"status": "registered", "org_id": org.id, "user_id": user.id, "role": user.role},
            status_code=status.HTTP_201_CREATED,
        )
    )
    _issue_session_cookies(db, resp, user=user)
    db.commit()
    return resp


@router.post("/login")
@limiter.limit(lambda: get_settings().AUTH_RATE_LIMIT)
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
) -> Response:
    """Authenticate user with Argon2id verification, lockout protection, and custody logging."""
    norm_email = email.strip().lower()
    user = db.execute(select(User).where(User.email == norm_email)).scalar_one_or_none()

    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if is_account_locked(user.locked_until):
        append_custody_entry(
            db,
            org_id=user.org_id,
            action="login_locked",
            actor_id=user.id,
            actor_email=user.email,
            details={"reason": "account_locked"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to repeated failed logins. Try again later.",
        )

    if not verify_password(password, user.password_hash):
        user.failed_login_attempts += 1
        user.locked_until = compute_lockout_until(user.failed_login_attempts)
        append_custody_entry(
            db,
            org_id=user.org_id,
            action="login_failed",
            actor_id=user.id,
            actor_email=user.email,
            details={"failed_attempts": user.failed_login_attempts},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    append_custody_entry(
        db,
        org_id=user.org_id,
        action="login",
        actor_id=user.id,
        actor_email=user.email,
        details={"role": user.role},
    )

    resp: Response = (
        RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
        if _wants_html(request)
        else JSONResponse(
            content={"status": "authenticated", "org_id": user.org_id, "role": user.role}
        )
    )
    _issue_session_cookies(db, resp, user=user)
    db.commit()
    return resp


@router.post("/logout")
def logout(
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    """Revoke server-side session and clear auth cookies."""
    ctx.session.revoked_at = datetime.now(UTC)
    append_custody_entry(
        db,
        org_id=ctx.org.id,
        action="logout",
        actor_id=ctx.user.id,
        actor_email=ctx.user.email,
    )
    db.commit()

    resp: Response = (
        RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        if _wants_html(request)
        else JSONResponse(content={"status": "logged_out"})
    )
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    resp.delete_cookie(CSRF_COOKIE_NAME, path="/")
    return resp


@router.get("/me")
def me(ctx: AuthContext = Depends(require_auth)) -> dict[str, str]:
    """Return current authenticated user profile."""
    return {
        "user_id": ctx.user.id,
        "email": ctx.user.email,
        "full_name": ctx.user.full_name,
        "role": ctx.user.role,
        "org_id": ctx.org.id,
        "org_name": ctx.org.name,
        "plan_tier": ctx.org.plan_tier,
    }
