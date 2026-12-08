"""Normalized security event model."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class Event(Base):
    """Normalized forensic event extracted from uploaded logs."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False
    )
    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    evidence_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("evidence_files.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    host: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    user: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), default="", index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="info", nullable=False)
    raw_ref: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    meta_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
