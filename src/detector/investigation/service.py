"""Read-only investigation orchestration shared by the API and the MCP server."""

from __future__ import annotations

import logging
import time

from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.investigation.evidence import collect_alert_evidence, collect_person_baseline
from detector.investigation.guardrails import GuardrailError, validate_citations
from detector.investigation.providers import (
    Summarizer,
    SummarizerError,
    TemplateSummarizer,
    resolve_summarizer,
)
from detector.investigation.schemas import (
    EvidenceBundle,
    InvestigationDraft,
    InvestigationResponse,
    OpenAlertSummary,
    PersonBaseline,
    ProviderMetadata,
)
from detector.models import Alert
from detector.site import as_utc

logger = logging.getLogger(__name__)


class AlertNotFoundError(LookupError):
    """The requested alert id is not stored."""


class PersonNotFoundError(LookupError):
    """The requested badge has no stored swipes."""


def list_open_alerts(session: Session, *, limit: int = 50) -> list[OpenAlertSummary]:
    rows = session.scalars(
        select(Alert)
        .where(Alert.status == "open", Alert.suppressed.is_(False))
        .order_by(Alert.occurred_at.desc(), Alert.id.desc())
        .limit(limit)
    ).all()
    return [
        OpenAlertSummary(
            id=row.id,
            badge_id=row.badge_id,
            zone=row.zone,
            door_id=row.door_id,
            severity=row.severity,
            score=row.score,
            detectors=list(row.detectors or []),
            occurred_at=as_utc(row.occurred_at).isoformat(),
            status=row.status,
            suppressed=bool(row.suppressed),
        )
        for row in rows
    ]


def get_alert_evidence(session: Session, alert_id: int) -> EvidenceBundle:
    bundle = collect_alert_evidence(session, alert_id)
    if bundle is None:
        raise AlertNotFoundError(f"Alert {alert_id} not found")
    return bundle


def get_person_baseline(session: Session, badge_id: str) -> PersonBaseline:
    baseline = collect_person_baseline(session, badge_id)
    if baseline is None:
        raise PersonNotFoundError(f"Badge {badge_id} not found")
    return baseline


def investigate_alert(
    session: Session,
    alert_id: int,
    *,
    summarizer: Summarizer | None = None,
) -> InvestigationResponse:
    """Build a cited investigation. Does not change alert status or other rows."""

    bundle = get_alert_evidence(session, alert_id)
    started = time.perf_counter()
    chosen, resolve_error = _resolve(summarizer)
    draft, metadata = _summarize_with_fallback(chosen, bundle, resolve_error)
    metadata.latency_ms = round((time.perf_counter() - started) * 1000, 3)
    return InvestigationResponse(alert_id=alert_id, provider=metadata, **draft.model_dump())


def _resolve(summarizer: Summarizer | None) -> tuple[Summarizer, str | None]:
    if summarizer is not None:
        return summarizer, None
    try:
        return resolve_summarizer(), None
    except SummarizerError as exc:
        logger.info("investigation provider unavailable, using template: %s", exc)
        return TemplateSummarizer(), f"{type(exc).__name__}: {exc}"


def _summarize_with_fallback(
    summarizer: Summarizer,
    bundle: EvidenceBundle,
    resolve_error: str | None,
) -> tuple[InvestigationDraft, ProviderMetadata]:
    if resolve_error is not None:
        draft = _validated_draft(summarizer, bundle)
        return draft, ProviderMetadata(
            name=summarizer.name,
            model=summarizer.model,
            used_fallback=True,
            fallback_reason=resolve_error,
        )
    try:
        draft = _validated_draft(summarizer, bundle)
        return draft, ProviderMetadata(name=summarizer.name, model=summarizer.model)
    except (GuardrailError, SummarizerError, ValueError) as exc:
        if summarizer.name == TemplateSummarizer.name:
            raise
        logger.info("investigation provider failed, falling back to template: %s", exc)
        fallback = TemplateSummarizer()
        draft = _validated_draft(fallback, bundle)
        return draft, ProviderMetadata(
            name=fallback.name,
            model=fallback.model,
            used_fallback=True,
            fallback_reason=f"{type(exc).__name__}: {exc}",
        )


def _validated_draft(summarizer: Summarizer, bundle: EvidenceBundle) -> InvestigationDraft:
    draft = summarizer.summarize(bundle)
    validate_citations(draft, bundle)
    return draft
