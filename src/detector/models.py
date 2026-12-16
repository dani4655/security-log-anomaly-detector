"""Persistence models for badge events, alerts, patrol assignments, and Kafka dedupe.

`planted_anomaly` is an evaluation label that ships with the synthetic log.
Detectors must not read it. Metrics reads it after alerts are written.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    false,
)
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
    feedback_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    suppressed: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), index=True
    )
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


class ProcessedEvent(Base):
    """Kafka eventId values that have already been ingested.

    The detector's own integer event id is assigned on insert and is not this
    value. A redelivery of the same eventId is skipped.
    """

    __tablename__ = "processed_events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class KafkaConsumerMetric(Base):
    """Singleton counters written by the consumer and read by GET /model/metrics."""

    __tablename__ = "kafka_consumer_metrics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    consumed: Mapped[int] = mapped_column(Integer, default=0)
    deduped: Mapped[int] = mapped_column(Integer, default=0)
    dlq: Mapped[int] = mapped_column(Integer, default=0)
    lag: Mapped[int | None] = mapped_column(Integer, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Suppression(Base):
    """A time-bounded rule that flags matching alerts without deleting them.

    Exactly one of badge, door, or zone is set. The row stays in `alerts`
    with `suppressed` true while this rule is unexpired and the alert time
    falls inside the window, so the review queue can hide it and the audit
    trail still has the detection.
    """

    __tablename__ = "suppressions"
    __table_args__ = (
        CheckConstraint(
            "(badge_id IS NOT NULL AND door_id IS NULL AND zone IS NULL) OR "
            "(badge_id IS NULL AND door_id IS NOT NULL AND zone IS NULL) OR "
            "(badge_id IS NULL AND door_id IS NULL AND zone IS NOT NULL)",
            name="ck_suppressions_one_scope",
        ),
        Index("ix_suppressions_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    badge_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    door_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    zone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ends_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(64))
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ModelVersion(Base):
    """One IsolationForest fit: the window it saw, the parameters, and the metrics."""

    __tablename__ = "model_versions"

    id: Mapped[int] = mapped_column(primary_key=True)
    trained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    holdout_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    holdout_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    parameters: Mapped[dict] = mapped_column(JSON)
    metrics: Mapped[dict] = mapped_column(JSON)
    training_events: Mapped[int] = mapped_column(Integer)
    excluded_event_count: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class DriftCheck(Base):
    """One feature's PSI from one `GET /model/drift` call.

    Prometheus scrapes refresh gauges and do not insert these rows. The table
    is a local history of explicit checks on the synthetic log.
    """

    __tablename__ = "drift_checks"
    __table_args__ = (Index("ix_drift_checks_checked_at", "checked_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    model_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("model_versions.id"), nullable=True
    )
    feature: Mapped[str] = mapped_column(String(64))
    psi: Mapped[float | None] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(16))
    reference_samples: Mapped[int] = mapped_column(Integer)
    recent_samples: Mapped[int] = mapped_column(Integer)
    reference_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reference_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recent_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recent_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
