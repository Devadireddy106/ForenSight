"""Authentication, RBAC, CSRF, and strict tenant-isolation dependencies."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import (
    SESSION_COOKIE_NAME,
    ensure_utc,
    hash_session_token,
    verify_csrf_token,
)
from app.models.case import Case
from app.models.organization import Organization
from app.models.user import User, UserSession


@dataclass
class AuthContext:
    """Authenticated request context bound strictly to one user and organization."""

    user: User
    org: Organization
    session: UserSession


class RedirectToLoginError(Exception):
    """Raised by HTML page routes when an unauthenticated user must be redirected."""


def get_optional_auth(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext | None:
    """Resolve authenticated user and org from HttpOnly session cookie, if valid."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        return None

    token_hash = hash_session_token(raw_token)
    sess = db.execute(
        select(UserSession).where(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    if sess is None:
        return None

    now = datetime.now(UTC)
    exp = ensure_utc(sess.expires_at)
    if exp is None or exp <= now:
        return None

    user = db.execute(
        select(User).where(
            User.id == sess.user_id,
            User.org_id == sess.org_id,
            User.is_active.is_(True),
        )
    ).scalar_one_or_none()
    if user is None:
        return None

    org = db.execute(
        select(Organization).where(Organization.id == sess.org_id)
    ).scalar_one_or_none()
    if org is None:
        return None

    return AuthContext(user=user, org=org, session=sess)


def require_auth(
    ctx: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    """Require an authenticated user for API routes."""
    if ctx is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return ctx


def require_page_auth(
    ctx: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    """Require an authenticated user for HTML pages (redirects to /login)."""
    if ctx is None:
        raise RedirectToLoginError()
    return ctx


def require_roles(*allowed_roles: str):
    """Dependency factory enforcing RBAC role checks."""

    def _checker(ctx: AuthContext = Depends(require_auth)) -> AuthContext:
        if ctx.user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{ctx.user.role}' is not permitted for this action.",
            )
        return ctx

    return _checker


async def require_csrf(
    request: Request,
    ctx: AuthContext = Depends(require_auth),
) -> AuthContext:
    """Verify synchronizer CSRF token from header or form field."""
    header_token = request.headers.get("X-CSRF-Token")
    provided = header_token
    if not provided:
        content_type = request.headers.get("content-type", "")
        if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
            form = await request.form()
            raw_val = form.get("csrf_token")
            provided = str(raw_val) if raw_val is not None else None
    if not verify_csrf_token(ctx.session.csrf_token, provided):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )
    return ctx


def get_org_case_or_404(db: Session, org_id: str, case_id: str) -> Case:
    """Fetch a case strictly scoped by org_id; never expose cross-tenant IDs."""
    case = db.execute(
        select(Case).where(Case.id == case_id, Case.org_id == org_id)
    ).scalar_one_or_none()
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found.",
        )
    return case
