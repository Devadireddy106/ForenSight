"""FastAPI application factory and entrypoint for ForenSight."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from app.api import admin, auth, cases, pages
from app.api.deps import RedirectToLoginError
from app.core.config import get_settings
from app.core.database import init_db
from app.core.logging import app_logger
from app.core.security import SecurityHeadersMiddleware, limiter


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialize storage directories and database schema on startup."""
    settings = get_settings()
    settings.EVIDENCE_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    if settings.is_using_placeholder_key:
        app_logger.warning(
            "Using demo placeholder FORENSIGHT_MASTER_KEY; set a random 32-byte key in production."
        )
    app_logger.info("ForenSight started in %s mode.", settings.FORENSIGHT_ENV)
    yield


def create_app() -> FastAPI:
    """Create and configure the ForenSight FastAPI instance."""
    settings = get_settings()
    app = FastAPI(
        title=settings.FORENSIGHT_APP_NAME,
        description="Evidence-grade incident triage in minutes.",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None if settings.is_production else "/api/docs",
        redoc_url=None,
    )

    limiter.enabled = not settings.DISABLE_RATE_LIMIT
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]

    @app.exception_handler(RedirectToLoginError)
    async def _redirect_to_login(
        _request: Request, _exc: RedirectToLoginError
    ) -> RedirectResponse:
        return RedirectResponse(url="/login", status_code=303)

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(SlowAPIMiddleware)

    static_dir = Path(__file__).resolve().parent / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    app.include_router(pages.router)
    app.include_router(auth.router)
    app.include_router(cases.router)
    app.include_router(admin.router)
    return app


app = create_app()
