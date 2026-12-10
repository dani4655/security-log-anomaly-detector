"""Request and response models."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from detector.site import as_utc

PersonType = Literal["employee", "contractor", "visitor", "guard"]
Sensitivity = Literal["low", "medium", "high", "critical"]
Result = Literal["granted", "denied"]
Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "false_positive"]


class EventCreate(BaseModel):
    badge_id: str = Field(
        min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$", examples=["EMP-014"]
    )
    person_type: PersonType
    door_id: str = Field(min_length=1, max_length=32, examples=["HC-C1"])
    zone: str = Field(min_length=1, max_length=64, examples=["Isolation Suite"])
    zone_sensitivity: Sensitivity
    occurred_at: datetime = Field(description="Event timestamp. Naive values are read as UTC.")
    result: Result
    planted_anomaly: bool = Field(
        default=False,
        description="Evaluation label from the synthetic generator. Not a model feature.",
    )
    anomaly_type: str | None = Field(default=None, max_length=64)

    @field_validator("occurred_at")
    @classmethod
    def normalize_time(cls, value: datetime) -> datetime:
        return as_utc(value)

    @field_validator("anomaly_type")
    @classmethod
    def blank_type(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return text or None


class EventBatch(BaseModel):
    events: list[EventCreate] = Field(min_length=1, max_length=20_000)


class IngestResponse(BaseModel):
    inserted: int
    event_ids: list[int]
    alerts_created: int


class AlertRead(BaseModel):
    id: int
    badge_id: str
    zone: str
    door_id: str
    zone_sensitivity: str
    severity: Severity
    score: float = Field(ge=0, le=1)
    reasons: list[str]
    detectors: list[str]
    event_ids: list[int]
    occurred_at: datetime
    status: AlertStatus
    note: str | None
    created_at: datetime
    updated_at: datetime


class AlertPage(BaseModel):
    items: list[AlertRead]
    total: int
    limit: int
    offset: int


class AlertUpdate(BaseModel):
    status: AlertStatus | None = None
    note: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def require_a_change(self) -> AlertUpdate:
        if self.status is None and self.note is None:
            raise ValueError("Provide a status, a note, or both")
        if self.status == "false_positive" and not (self.note and self.note.strip()):
            raise ValueError("A note is required when marking an alert as a false positive")
        return self


class ZoneUsage(BaseModel):
    zone: str
    zone_sensitivity: str
    visits: int


class BadgeProfile(BaseModel):
    badge_id: str
    person_type: PersonType
    event_count: int
    granted_count: int
    denied_count: int
    denial_rate: float
    first_seen: datetime
    last_seen: datetime
    zones: list[ZoneUsage]
    doors: list[str]
    active_hours: list[int]
    busiest_hour: int | None
    alert_count: int
    open_alert_count: int


class TypeScore(BaseModel):
    planted: int
    detected: int
    recall: float


class MetricsResponse(BaseModel):
    precision: float
    recall: float
    f1: float
    true_positives: int
    false_positives: int
    false_negatives: int
    planted_events: int
    flagged_events: int
    total_events: int
    alert_count: int
    by_type: dict[str, TypeScore]
    model_trained: bool
    trained_at: datetime | None = None
    training_events: int | None = None
    contamination: float | None = None
    features: list[str] | None = None
    evaluation_note: str
    kafka_consumed: int = Field(
        default=0,
        description="Gate messages newly stored from Kafka.",
    )
    kafka_deduped: int = Field(
        default=0,
        description="Redeliveries skipped because eventId was already stored.",
    )
    kafka_dlq: int = Field(
        default=0,
        description="Messages published to the site.gate-events.dlq topic.",
    )
    kafka_consumer_lag: int | None = Field(
        default=None,
        description="Last consumer lag sample, in messages, summed across assigned partitions.",
    )


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    database: Literal["ok", "error"]
    model_loaded: bool


class RouteStop(BaseModel):
    door_id: str
    zone: str
    zone_sensitivity: Sensitivity


class RouteCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80, examples=["Perimeter"])
    expected_interval_minutes: int = Field(ge=30, le=240, examples=[90])
    door_ids: list[str] = Field(min_length=2, max_length=12, examples=[["HC-A1", "HC-H1"]])

    @field_validator("name")
    @classmethod
    def strip_name(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("name is required")
        return text

    @field_validator("door_ids")
    @classmethod
    def unique_doors(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("door_ids cannot repeat")
        return value


class RouteRead(BaseModel):
    id: int
    name: str
    expected_interval_minutes: int
    door_ids: list[str]
    stops: list[RouteStop]
    created_at: datetime


class PatrolShiftRead(BaseModel):
    id: int
    badge_id: str
    route_id: int
    route_name: str
    starts_at: datetime
    ends_at: datetime
    coverage_pct: float | None
    completed_rounds: int | None
    expected_rounds: int | None
    max_gap_minutes: float | None
    average_round_minutes: float | None
    route_order_adherence: float | None
    sensitive_zone_coverage_pct: float | None
    score: float | None = Field(default=None, ge=0, le=100)
    finding_count: int


class PatrolShiftPage(BaseModel):
    items: list[PatrolShiftRead]
    total: int
    limit: int
    offset: int


class TimelineSwipe(BaseModel):
    event_id: int
    occurred_at: datetime
    door_id: str
    zone: str
    zone_sensitivity: str
    result: Result
    on_route: bool


class PatrolShiftDetail(PatrolShiftRead):
    findings: list[str]
    timeline: list[TimelineSwipe]
    alerts: list[AlertRead]


class PatrolShiftTrend(BaseModel):
    id: int
    starts_at: datetime
    ends_at: datetime
    score: float | None
    coverage_pct: float | None


class GuardPatrolSummary(BaseModel):
    badge_id: str
    shift_count: int
    average_score: float
    lowest_score: float
    highest_score: float
    shifts: list[PatrolShiftTrend]
