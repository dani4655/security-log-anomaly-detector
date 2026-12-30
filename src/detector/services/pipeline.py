"""Turn stored swipes into alerts.

Rules always run. When a model file is present, forest anomalies corroborate
rule alerts and can open their own alert if a feature is outside the routine
envelope. Reviewed alerts are left alone. Open alerts are replaced by the
current run so scores stay in sync with the latest model.
"""

from __future__ import annotations

import hashlib
import logging
import time
from datetime import UTC, datetime

import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.domain import PATROL_DETECTORS, RuleHit, Swipe
from detector.models import Alert, Event
from detector.services.feedback import apply_suppressions
from detector.services.model import (
    corroboration_sentence,
    explain_row,
    load_bundle,
    model_only_reasons,
    severity_for_score,
)
from detector.services.model import (
    score_events as score_event_frame,
)
from detector.services.prometheus_metrics import ALERTS_RAISED, SCORING_DURATION
from detector.services.rules import detect_rules
from detector.site import SENSITIVITY_RANK, as_utc
from detector.tracing import scoring_span, set_scoring_attributes

logger = logging.getLogger(__name__)

MODEL_CLUSTER_GAP_SECONDS = 30 * 60
# Below this, decision_function is only barely past the forest boundary.
# Attaching "the model agrees" at 0.50 reads like a coin flip, so rule alerts
# stay rule-only unless the forest score is clearly elevated.
MODEL_AGREE_MIN_SCORE = 0.6


def sync_alerts(session: Session) -> int:
    started = time.perf_counter()
    try:
        return _sync_alerts(session)
    finally:
        SCORING_DURATION.observe(time.perf_counter() - started)


def _sync_alerts(session: Session) -> int:
    events = model_events(
        list(session.scalars(select(Event).order_by(Event.occurred_at, Event.id)))
    )
    swipes = [to_swipe(event) for event in events]
    with scoring_span(event_count=len(events)) as span:
        hits = detect_rules(swipes)
        bundle = load_bundle()
        anomaly_score = None
        if bundle is not None and events:
            scored = score_event_frame(bundle, events_frame(events))
            hits = _apply_model(hits, swipes, scored, bundle["reference"])
            if not scored.empty:
                anomaly_score = float(scored["score"].max())
        _decorate(hits, swipes)
        created = _upsert(session, hits, family="access")
        set_scoring_attributes(
            span,
            anomaly_score=anomaly_score,
            rule_hits=sorted({rule for hit in hits for rule in hit.rules}),
        )
    logger.info(
        "detection finished events=%s alerts_created=%s model=%s",
        len(events),
        created,
        bundle is not None,
    )
    return created


def model_events(events: list[Event]) -> list[Event]:
    """Occupant swipes the forest and the access rules are fit on.

    A guard's job is to be at the readers. Those swipes are scored by patrol
    analysis instead, so they do not move the occupant model.
    """

    return [event for event in events if event.person_type != "guard"]


def events_frame(events: list[Event]) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "event_id": event.id,
                "badge_id": event.badge_id,
                "door_id": event.door_id,
                "zone": event.zone,
                "zone_sensitivity": event.zone_sensitivity,
                "occurred_at": as_utc(event.occurred_at),
                "result": event.result,
            }
            for event in events
        ]
    )


def to_swipe(event: Event) -> Swipe:
    return Swipe(
        event_id=event.id,
        badge_id=event.badge_id,
        person_type=event.person_type,
        door_id=event.door_id,
        zone=event.zone,
        zone_sensitivity=event.zone_sensitivity,
        occurred_at=as_utc(event.occurred_at),
        result=event.result,
    )


def fingerprint(hit: RuleHit) -> str:
    rules = ",".join(sorted(hit.basis_rules()))
    event_ids = ",".join(str(event_id) for event_id in sorted(set(hit.event_ids)))
    raw = f"{hit.badge_id}|{rules}|{event_ids}"
    if hit.identity:
        raw = f"{raw}|{hit.identity}"
    return hashlib.sha256(raw.encode()).hexdigest()[:40]


def alert_family(detectors: list[str] | None) -> str:
    names = set(detectors or [])
    if names and names <= PATROL_DETECTORS:
        return "patrol"
    return "access"


def _apply_model(
    hits: list[RuleHit],
    swipes: list[Swipe],
    scored: pd.DataFrame,
    reference: dict,
) -> list[RuleHit]:
    anomaly_ids = {int(event_id) for event_id in scored.index[scored["anomaly"]]}
    candidate_ids = {int(event_id) for event_id in scored.index[scored["candidate"]]}
    scores = {int(event_id): float(value) for event_id, value in scored["score"].items()}
    covered: set[int] = set()
    updated: list[RuleHit] = []
    for hit in hits:
        covered.update(hit.event_ids)
        flagged = [event_id for event_id in hit.event_ids if event_id in anomaly_ids]
        if flagged:
            best = max(flagged, key=lambda event_id: scores[event_id])
            if scores[best] >= MODEL_AGREE_MIN_SCORE:
                sentence = corroboration_sentence(
                    scores[best], explain_row(scored.loc[best], reference)
                )
                if "isolation_forest" not in hit.rules:
                    hit.rules = [*hit.rules, "isolation_forest"]
                hit.reasons = [*hit.reasons, sentence]
                hit.score = max(hit.score, scores[best])
        updated.append(hit)

    leftovers = [
        swipe
        for swipe in swipes
        if swipe.event_id in anomaly_ids
        and swipe.event_id in candidate_ids
        and swipe.event_id not in covered
    ]
    updated.extend(_model_only(leftovers, scored, reference, scores))
    return updated


def _model_only(
    swipes: list[Swipe],
    scored: pd.DataFrame,
    reference: dict,
    scores: dict[int, float],
) -> list[RuleHit]:
    grouped: dict[str, list[Swipe]] = {}
    for swipe in sorted(swipes, key=lambda item: (item.badge_id, item.occurred_at, item.event_id)):
        grouped.setdefault(swipe.badge_id, []).append(swipe)

    hits: list[RuleHit] = []
    for badge_id, badge_swipes in grouped.items():
        cluster: list[Swipe] = []
        for swipe in badge_swipes:
            if not cluster:
                cluster = [swipe]
                continue
            gap = (swipe.occurred_at - cluster[-1].occurred_at).total_seconds()
            if gap <= MODEL_CLUSTER_GAP_SECONDS:
                cluster.append(swipe)
                continue
            hits.append(_model_hit(badge_id, cluster, scored, reference, scores))
            cluster = [swipe]
        if cluster:
            hits.append(_model_hit(badge_id, cluster, scored, reference, scores))
    return hits


def _model_hit(
    badge_id: str,
    cluster: list[Swipe],
    scored: pd.DataFrame,
    reference: dict,
    scores: dict[int, float],
) -> RuleHit:
    best = max(cluster, key=lambda swipe: scores[swipe.event_id])
    score = scores[best.event_id]
    return RuleHit(
        badge_id=badge_id,
        event_ids=[swipe.event_id for swipe in cluster],
        rules=["isolation_forest"],
        fingerprint_rules=["isolation_forest"],
        reasons=model_only_reasons(
            score, len(cluster), explain_row(scored.loc[best.event_id], reference)
        ),
        severity=severity_for_score(score),
        score=score,
    )


def _decorate(hits: list[RuleHit], swipes: list[Swipe]) -> None:
    by_id = {swipe.event_id: swipe for swipe in swipes}
    for hit in hits:
        chosen = [by_id[event_id] for event_id in hit.event_ids if event_id in by_id]
        if not chosen:
            continue
        primary = max(
            chosen,
            key=lambda swipe: (SENSITIVITY_RANK[swipe.zone_sensitivity], swipe.occurred_at),
        )
        hit.zone = primary.zone
        hit.door_id = primary.door_id
        hit.zone_sensitivity = primary.zone_sensitivity
        hit.occurred_at = max(swipe.occurred_at for swipe in chosen)


def replace_alerts(session: Session, hits: list[RuleHit], *, family: str) -> int:
    """Insert hits for one alert family and delete stale open rows in that family."""

    return _upsert(session, hits, family=family)


def _upsert(session: Session, hits: list[RuleHit], *, family: str) -> int:
    existing = {row.fingerprint: row for row in session.scalars(select(Alert))}
    seen: set[str] = set()
    created = 0
    new_alerts: list[Alert] = []
    raised: list[tuple[str, str]] = []
    now = datetime.now(UTC)
    for hit in hits:
        if hit.occurred_at is None:
            continue
        if not hit.event_ids and hit.patrol_shift_id is None:
            continue
        token = fingerprint(hit)
        seen.add(token)
        score = round(min(1.0, max(0.0, float(hit.score))), 4)
        event_ids = [int(event_id) for event_id in hit.event_ids]
        if token in existing:
            row = existing[token]
            if row.status == "open":
                row.severity = hit.severity
                row.score = score
                row.reasons = list(hit.reasons)
                row.detectors = list(hit.rules)
                row.event_ids = event_ids
                row.zone = hit.zone
                row.door_id = hit.door_id
                row.zone_sensitivity = hit.zone_sensitivity
                row.occurred_at = hit.occurred_at
                row.patrol_shift_id = hit.patrol_shift_id
                row.updated_at = now
            continue
        row = Alert(
            fingerprint=token,
            badge_id=hit.badge_id,
            zone=hit.zone,
            door_id=hit.door_id,
            zone_sensitivity=hit.zone_sensitivity,
            severity=hit.severity,
            score=score,
            reasons=list(hit.reasons),
            detectors=list(hit.rules),
            event_ids=event_ids,
            occurred_at=hit.occurred_at,
            patrol_shift_id=hit.patrol_shift_id,
            status="open",
            note=None,
            feedback_reason=None,
            suppressed=False,
            created_at=now,
            updated_at=now,
        )
        session.add(row)
        new_alerts.append(row)
        created += 1
        for name in hit.rules or ["unknown"]:
            raised.append((name, hit.severity))
    for token, row in existing.items():
        if alert_family(row.detectors) != family:
            continue
        if token not in seen and row.status == "open":
            session.delete(row)
    session.flush()
    apply_suppressions(session, now=now)
    from detector.services.webhooks import enqueue_created_alerts

    enqueue_created_alerts(session, new_alerts)
    for name, severity in raised:
        ALERTS_RAISED.labels(type=name, severity=severity).inc()
    return created
