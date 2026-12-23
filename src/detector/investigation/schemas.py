"""Pydantic types for evidence bundles and investigation responses."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

EvidenceKind = Literal["alert", "event", "rule", "model", "feature", "baseline", "feedback"]


class EvidenceItem(BaseModel):
    evidence_id: str = Field(min_length=1)
    kind: EvidenceKind
    summary: str = Field(min_length=1)
    payload: dict[str, Any]


class EvidenceBundle(BaseModel):
    alert_id: int
    badge_id: str
    items: list[EvidenceItem]

    def ids(self) -> set[str]:
        return {item.evidence_id for item in self.items}

    def by_kind(self, kind: EvidenceKind) -> list[EvidenceItem]:
        return [item for item in self.items if item.kind == kind]


class EvidenceReference(BaseModel):
    evidence_id: str = Field(min_length=1)
    claim: str = Field(min_length=1)


class InvestigationDraft(BaseModel):
    """Summarizer output before provider metadata is attached."""

    summary: str = Field(min_length=1)
    evidence_references: list[EvidenceReference] = Field(min_length=1)
    severity_rationale: str = Field(min_length=1)
    suggested_next_checks: list[str] = Field(min_length=1)


class ProviderMetadata(BaseModel):
    name: str
    model: str | None = None
    used_fallback: bool = False
    fallback_reason: str | None = None
    latency_ms: float = Field(default=0, ge=0)


class InvestigationResponse(InvestigationDraft):
    alert_id: int
    provider: ProviderMetadata


class OpenAlertSummary(BaseModel):
    id: int
    badge_id: str
    zone: str
    door_id: str
    severity: str
    score: float
    detectors: list[str]
    occurred_at: str
    status: str
    suppressed: bool


class PersonBaseline(BaseModel):
    badge_id: str
    person_type: str
    event_count: int
    granted_count: int
    denied_count: int
    denial_rate: float
    first_seen: str
    last_seen: str
    zones: list[dict[str, Any]]
    doors: list[str]
    active_hours: list[int]
    busiest_hour: int | None
    alert_count: int
    open_alert_count: int
