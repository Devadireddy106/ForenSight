"""Pytest fixtures providing isolated temporary SQLite DB, storage dir, and TestClient."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Configure isolated database and encrypted evidence storage per test."""
    db_path = tmp_path / "test_forensight.db"
    store_path = tmp_path / "evidence_store"
    store_path.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("FORENSIGHT_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("EVIDENCE_STORAGE_DIR", str(store_path))
    monkeypatch.setenv("FORENSIGHT_MASTER_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    monkeypatch.setenv("FORENSIGHT_SESSION_SECRET", "test-session-secret-not-for-prod-1234567890")
    monkeypatch.setenv("DISABLE_RATE_LIMIT", "true")
    monkeypatch.setenv("COOKIE_SECURE", "false")

    from app.core import config, database

    config.get_settings.cache_clear()
    new_engine = database.create_db_engine(f"sqlite:///{db_path.as_posix()}")
    database.engine = new_engine
    database.SessionLocal = sessionmaker(
        bind=new_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    from app import models  # noqa: F401

    database.Base.metadata.create_all(bind=new_engine)
    yield tmp_path
    new_engine.dispose()
    config.get_settings.cache_clear()


@pytest.fixture()
def db_session(isolated_env: Path) -> Generator[Session, None, None]:
    """Provide a clean SQLAlchemy session bound to the isolated test DB."""
    from app.core.database import SessionLocal

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def client(isolated_env: Path) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient configured against the isolated test DB."""
    from app.main import create_app

    app = create_app()
    with TestClient(app) as tc:
        yield tc
