"""Request and response models."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from detector.site import as_utc

PersonType = Literal["employee", "contractor", "visitor", "guard"]
Sensitivity = Literal["low", "medium", "high", "critical"]
Result = Literal["granted", "denied"]
Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "false_positive"]
FalsePositiveReason = Literal[
    "known_shift_pattern",
    "maintenance",
    "tailgating_drill",
    "other",
]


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


class TokenRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    role: Literal["viewer", "analyst", "admin"]
    subject: str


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
    feedback_reason: FalsePositiveReason | None = None
    suppressed: bool = False
    escalated_at: datetime | None = None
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
    feedback_reason: FalsePositiveReason | None = None

    @model_validator(mode="after")
    def require_a_change(self) -> AlertUpdate:
        if self.status is None and self.note is None and self.feedback_reason is None:
            raise ValueError("Provide a status, a note, a feedback reason, or a combination")
        if self.status == "false_positive" and not (self.note and self.note.strip()):
            raise ValueError("A note is required when marking an alert as a false positive")
        if self.feedback_reason is not None and self.status not in (None, "false_positive"):
            raise ValueError("feedback_reason is only allowed when status is false_positive")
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


class WindowMetrics(BaseModel):
    """Event-level scores for one side of the time split."""

    precision: float
    recall: float
    f1: float
    true_positives: int
    false_positives: int
    false_negatives: int
    planted_events: int
    flagged_events: int
    false_positive_rate: float = Field(
        description="Non-planted events on an access alert, divided by non-planted events."
    )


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
    in_sample: WindowMetrics
    holdout: WindowMetrics
    false_positive_rate_before_feedback: float = Field(
        description=(
            "Holdout false-positive rate from the last train, with confirmed "
            "false-positive events still included in the fit."
        )
    )
    false_positive_rate_after_feedback: float = Field(
        description=(
            "Holdout false-positive rate from the last train, after those "
            "events were excluded from the fit."
        )
    )
    holdout_start: datetime
    feedback_policy: Literal["exclude"] = "exclude"
    excluded_event_count: int = 0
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


class SuppressionCreate(BaseModel):
    badge_id: str | None = Field(default=None, max_length=64)
    door_id: str | None = Field(default=None, max_length=32)
    zone: str | None = Field(default=None, max_length=64)
    starts_at: datetime = Field(description="Inclusive start of the alert time window.")
    ends_at: datetime = Field(description="Inclusive end of the alert time window.")
    expires_at: datetime = Field(description="The rule stops matching at this instant.")
    created_by: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    note: str | None = Field(default=None, max_length=2000)

    @field_validator("badge_id", "door_id", "zone", "note")
    @classmethod
    def blank_to_none(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        return text or None

    @field_validator("starts_at", "ends_at", "expires_at")
    @classmethod
    def normalize_time(cls, value: datetime) -> datetime:
        return as_utc(value)

    @model_validator(mode="after")
    def one_scope_and_a_window(self) -> SuppressionCreate:
        if self.badge_id is not None and re.fullmatch(r"[A-Za-z0-9_-]+", self.badge_id) is None:
            raise ValueError("badge_id must be letters, digits, '_' or '-'")
        scopes = [self.badge_id, self.door_id, self.zone]
        if sum(value is not None for value in scopes) != 1:
            raise ValueError("Set exactly one of badge_id, door_id, or zone")
        if self.ends_at <= self.starts_at:
            raise ValueError("ends_at must be after starts_at")
        return self


class SuppressionRead(BaseModel):
    id: int
    badge_id: str | None
    door_id: str | None
    zone: str | None
    starts_at: datetime
    ends_at: datetime
    expires_at: datetime
    created_by: str
    note: str | None
    active: bool
    created_at: datetime


class ModelVersionRead(BaseModel):
    id: int
    trained_at: datetime
    window_start: datetime
    window_end: datetime
    holdout_start: datetime
    holdout_end: datetime
    parameters: dict[str, Any]
    metrics: dict[str, Any]
    training_events: int
    excluded_event_count: int
    created_at: datetime


class GuardPatrolSummary(BaseModel):
    badge_id: str
    shift_count: int
    average_score: float
    lowest_score: float
    highest_score: float
    shifts: list[PatrolShiftTrend]


DriftStatus = Literal["ok", "warn", "drift"]
DriftFeatureName = Literal[
    "hour_of_day",
    "door_frequency",
    "zone_frequency",
    "events_per_badge_per_hour",
    "anomaly_score",
]


class DriftThresholds(BaseModel):
    warn: float = Field(description="PSI at or above this value is warn.")
    drift: float = Field(description="PSI at or above this value is drift.")


class DriftWindowRead(BaseModel):
    start: datetime | None
    end: datetime | None
    samples: int


class DriftFeatureRead(BaseModel):
    feature: DriftFeatureName
    psi: float | None
    status: DriftStatus
    reference_samples: int
    recent_samples: int
    limited_sample: bool = Field(
        description="True when either side has fewer than 30 samples, or PSI could not be computed."
    )


WebhookTier = Literal["primary", "escalation"]
WebhookDeliveryStatus = Literal["pending", "delivered", "dead_letter"]
WebhookEventType = Literal["alert.created", "alert.escalated"]


class WebhookCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80, examples=["soc-primary"])
    url: str = Field(
        min_length=1, max_length=2048, examples=["https://hooks.glassmere.example/soc"]
    )
    secret: str = Field(min_length=8, max_length=256)
    min_severity: Severity = "high"
    tier: WebhookTier = "primary"
    enabled: bool = True

    @field_validator("name", "url", "secret")
    @classmethod
    def strip_text(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("value is required")
        return text


class WebhookUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    url: str | None = Field(default=None, min_length=1, max_length=2048)
    secret: str | None = Field(default=None, min_length=8, max_length=256)
    min_severity: Severity | None = None
    tier: WebhookTier | None = None
    enabled: bool | None = None

    @field_validator("name", "url", "secret")
    @classmethod
    def strip_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not text:
            raise ValueError("value is required")
        return text

    @model_validator(mode="after")
    def require_a_change(self) -> WebhookUpdate:
        if all(
            getattr(self, field) is None
            for field in ("name", "url", "secret", "min_severity", "tier", "enabled")
        ):
            raise ValueError("Provide at least one field to update")
        return self


class WebhookRead(BaseModel):
    id: int
    name: str
    url: str
    secret: str
    min_severity: Severity
    tier: WebhookTier
    enabled: bool
    created_at: datetime


class WebhookCreated(WebhookRead):
    """Create response. `secret` is the plaintext value, returned only here."""


class WebhookDeliveryRead(BaseModel):
    id: int
    alert_id: int
    target_id: int
    event_type: WebhookEventType
    payload_json: dict[str, Any]
    status: WebhookDeliveryStatus
    attempts: int
    max_attempts: int
    next_attempt_at: datetime
    last_http_status: int | None
    last_error: str | None
    created_at: datetime
    delivered_at: datetime | None


class DispatchOnceResponse(BaseModel):
    claimed: int
    delivered: int
    retried: int
    dead_lettered: int


class EscalateOnceResponse(BaseModel):
    escalated: int
    deliveries_enqueued: int


class DriftResponse(BaseModel):
    status: DriftStatus
    thresholds: DriftThresholds
    model_version_id: int | None
    trained_at: datetime | None
    reference: DriftWindowRead
    recent: DriftWindowRead
    features: list[DriftFeatureRead]
    note: str
