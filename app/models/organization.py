"""Organization model for multi-tenant isolation and plan configuration."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Organization(Base):
    """Tenant organization owning users, cases, and custody ledger."""

    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    plan_tier: Mapped[str] = mapped_column(String(32), default="free", nullable=False)
    extra_case_credits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=90, nullable=False)
    white_label_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    white_label_tagline: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    users = relationship("User", back_populates="organization", cascade="all, delete-orphan")
    cases = relationship("Case", back_populates="organization", cascade="all, delete-orphan")
