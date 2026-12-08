"""Persistence models for badge events, analyst alerts, and nothing else.

`planted_anomaly` is an evaluation label that ships with the synthetic log.
Detectors must not read it. Metrics reads it after alerts are written.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from detector.db import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (Index("ix_events_badge_time", "badge_id", "occurred_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    badge_id: Mapped[str] = mapped_column(String(64), index=True)
    person_type: Mapped[str] = mapped_column(String(32))
    door_id: Mapped[str] = mapped_column(String(32))
    zone: Mapped[str] = mapped_column(String(64), index=True)
    zone_sensitivity: Mapped[str] = mapped_column(String(16))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    result: Mapped[str] = mapped_column(String(16))
    planted_anomaly: Mapped[bool] = mapped_column(Boolean, default=False)
    anomaly_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source: Mapped[str] = mapped_column(String(16), default="api")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_zone_time", "zone", "occurred_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    badge_id: Mapped[str] = mapped_column(String(64), index=True)
    zone: Mapped[str] = mapped_column(String(64))
    door_id: Mapped[str] = mapped_column(String(32))
    zone_sensitivity: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    score: Mapped[float] = mapped_column(Float)
    reasons: Mapped[list[str]] = mapped_column(JSON)
    detectors: Mapped[list[str]] = mapped_column(JSON)
    event_ids: Mapped[list[int]] = mapped_column(JSON)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
