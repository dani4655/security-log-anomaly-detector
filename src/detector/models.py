"""Persistence models for badge events, alerts, and patrol assignments.

`planted_anomaly` is an evaluation label that ships with the synthetic log.
Detectors must not read it. Metrics reads it after alerts are written.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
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
    patrol_shift_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PatrolRoute(Base):
    __tablename__ = "patrol_routes"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True)
    expected_interval_minutes: Mapped[int] = mapped_column(Integer)
    door_ids: Mapped[list[str]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PatrolShift(Base):
    __tablename__ = "patrol_shifts"
    __table_args__ = (Index("ix_patrol_shifts_badge_start", "badge_id", "starts_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    badge_id: Mapped[str] = mapped_column(String(64), index=True)
    route_id: Mapped[int] = mapped_column(ForeignKey("patrol_routes.id"))
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    ends_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    coverage_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    completed_rounds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    expected_rounds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_gap_minutes: Mapped[float | None] = mapped_column(Float, nullable=True)
    average_round_minutes: Mapped[float | None] = mapped_column(Float, nullable=True)
    route_order_adherence: Mapped[float | None] = mapped_column(Float, nullable=True)
    sensitive_zone_coverage_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    score: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    findings: Mapped[list[str]] = mapped_column(JSON, default=list)
    analyzed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
