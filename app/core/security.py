"""Authentication security, Argon2id hashing, CSRF, lockout, rate limiting, and headers."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Request, Response
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app.core.config import get_settings

_PASSWORD_HASHER = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

SESSION_COOKIE_NAME = "forensight_session"
CSRF_COOKIE_NAME = "forensight_csrf"


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _PASSWORD_HASHER.verify(password_hash, plain_password)
    except (VerifyMismatchError, Exception):
        return False


def generate_token() -> str:
    """Generate a cryptographically random URL-safe token."""
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Hash a session cookie token with SHA-256 before database storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def verify_csrf_token(expected_token: str, provided_token: str | None) -> bool:
    """Constant-time verification of CSRF token."""
    if not expected_token or not provided_token:
        return False
    return hmac.compare_digest(expected_token, provided_token)


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize naive datetimes (e.g. from SQLite) to UTC-aware datetimes."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def is_account_locked(locked_until: datetime | None, now: datetime | None = None) -> bool:
    """Check whether a user's lockout timestamp is still active."""
    if locked_until is None:
        return False
    current = now or datetime.now(UTC)
    return ensure_utc(locked_until) > current  # type: ignore[operator]


def compute_lockout_until(failed_attempts: int) -> datetime | None:
    """Return lockout expiration timestamp when max attempts threshold is reached."""
    settings = get_settings()
    if failed_attempts >= settings.LOCKOUT_MAX_ATTEMPTS:
        return datetime.now(UTC) + timedelta(minutes=settings.LOCKOUT_MINUTES)
    return None


def _rate_limit_key(request: Request) -> str:
    return get_remote_address(request)


limiter = Limiter(
    key_func=_rate_limit_key,
    default_limits=[get_settings().API_RATE_LIMIT],
    enabled=not get_settings().DISABLE_RATE_LIMIT,
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach hardened security headers to every HTTP response."""

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        response = await call_next(request)
        settings = get_settings()
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(), payment=()"
        )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if settings.COOKIE_SECURE or settings.is_production:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        return response
