"""Collect a stable, traceable evidence bundle for one alert."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.investigation.schemas import EvidenceBundle, EvidenceItem, PersonBaseline
from detector.models import Alert, Event
from detector.services.features import FEATURE_COLUMNS
from detector.services.model import load_bundle, score_events
from detector.services.pipeline import events_frame, model_events
from detector.services.profiles import build_profile
from detector.site import as_utc


def alert_evidence_id(alert_id: int) -> str:
    return f"evd:alert:{alert_id}"


def event_evidence_id(event_id: int) -> str:
    return f"evd:event:{event_id}"


def rule_evidence_id(alert_id: int, detector: str) -> str:
    return f"evd:rule:{alert_id}:{detector}"


def model_evidence_id(alert_id: int) -> str:
    return f"evd:model:{alert_id}"


def feature_evidence_id(alert_id: int, event_id: int) -> str:
    return f"evd:feature:{alert_id}:{event_id}"


def baseline_evidence_id(badge_id: str) -> str:
    return f"evd:baseline:{badge_id}"


def feedback_evidence_id(alert_id: int) -> str:
    return f"evd:feedback:{alert_id}"


def prior_feedback_evidence_id(alert_id: int, prior_alert_id: int) -> str:
    return f"evd:feedback:{alert_id}:prior:{prior_alert_id}"


def collect_alert_evidence(session: Session, alert_id: int) -> EvidenceBundle | None:
    """Return the evidence bundle for `alert_id`, or None when the alert is missing."""

    alert = session.get(Alert, alert_id)
    if alert is None:
        return None
    items = [
        _alert_item(alert),
        *_event_items(session, alert),
        *_rule_items(alert),
        *_model_items(session, alert),
        *_baseline_items(session, alert),
        *_feedback_items(session, alert),
    ]
    return EvidenceBundle(alert_id=alert.id, badge_id=alert.badge_id, items=items)


def collect_person_baseline(session: Session, badge_id: str) -> PersonBaseline | None:
    profile = build_profile(session, badge_id)
    if profile is None:
        return None
    return PersonBaseline(
        badge_id=profile["badge_id"],
        person_type=profile["person_type"],
        event_count=profile["event_count"],
        granted_count=profile["granted_count"],
        denied_count=profile["denied_count"],
        denial_rate=profile["denial_rate"],
        first_seen=as_utc(profile["first_seen"]).isoformat(),
        last_seen=as_utc(profile["last_seen"]).isoformat(),
        zones=list(profile["zones"]),
        doors=list(profile["doors"]),
        active_hours=list(profile["active_hours"]),
        busiest_hour=profile["busiest_hour"],
        alert_count=profile["alert_count"],
        open_alert_count=profile["open_alert_count"],
    )


def _alert_item(alert: Alert) -> EvidenceItem:
    occurred = as_utc(alert.occurred_at).isoformat()
    return EvidenceItem(
        evidence_id=alert_evidence_id(alert.id),
        kind="alert",
        summary=(
            f"Alert {alert.id} is {alert.severity} with score {alert.score:.2f} "
            f"for badge {alert.badge_id} at {alert.zone} ({alert.door_id})."
        ),
        payload={
            "alert_id": alert.id,
            "badge_id": alert.badge_id,
            "zone": alert.zone,
            "door_id": alert.door_id,
            "zone_sensitivity": alert.zone_sensitivity,
            "severity": alert.severity,
            "score": alert.score,
            "status": alert.status,
            "detectors": list(alert.detectors or []),
            "event_ids": [int(event_id) for event_id in (alert.event_ids or [])],
            "occurred_at": occurred,
            "suppressed": bool(alert.suppressed),
        },
    )


def _event_items(session: Session, alert: Alert) -> list[EvidenceItem]:
    event_ids = [int(event_id) for event_id in (alert.event_ids or [])]
    if not event_ids:
        return []
    rows = list(session.scalars(select(Event).where(Event.id.in_(event_ids)).order_by(Event.id)))
    items: list[EvidenceItem] = []
    for event in rows:
        occurred = as_utc(event.occurred_at).isoformat()
        items.append(
            EvidenceItem(
                evidence_id=event_evidence_id(event.id),
                kind="event",
                summary=(
                    f"Event {event.id}: badge {event.badge_id} {event.result} at "
                    f"{event.door_id} ({event.zone}) at {occurred}."
                ),
                payload={
                    "event_id": event.id,
                    "badge_id": event.badge_id,
                    "person_type": event.person_type,
                    "door_id": event.door_id,
                    "zone": event.zone,
                    "zone_sensitivity": event.zone_sensitivity,
                    "occurred_at": occurred,
                    "result": event.result,
                    "source": event.source,
                },
            )
        )
    return items


def _rule_items(alert: Alert) -> list[EvidenceItem]:
    detectors = list(alert.detectors or [])
    reasons = list(alert.reasons or [])
    items: list[EvidenceItem] = []
    for index, detector in enumerate(detectors):
        reason = reasons[index] if index < len(reasons) else ""
        items.append(
            EvidenceItem(
                evidence_id=rule_evidence_id(alert.id, detector),
                kind="rule",
                summary=f"Detector {detector} fired on alert {alert.id}.",
                payload={
                    "alert_id": alert.id,
                    "detector": detector,
                    "reason": reason,
                },
            )
        )
    if len(reasons) > len(detectors):
        for offset, reason in enumerate(reasons[len(detectors) :], start=len(detectors)):
            items.append(
                EvidenceItem(
                    evidence_id=rule_evidence_id(alert.id, f"reason-{offset}"),
                    kind="rule",
                    summary=f"Additional reason {offset} on alert {alert.id}.",
                    payload={"alert_id": alert.id, "detector": None, "reason": reason},
                )
            )
    return items


def _model_items(session: Session, alert: Alert) -> list[EvidenceItem]:
    items = [
        EvidenceItem(
            evidence_id=model_evidence_id(alert.id),
            kind="model",
            summary=f"Alert {alert.id} carries model-facing score {alert.score:.2f}.",
            payload={
                "alert_id": alert.id,
                "score": alert.score,
                "isolation_forest": "isolation_forest" in (alert.detectors or []),
                "model_loaded": load_bundle() is not None,
            },
        )
    ]
    items.extend(_feature_items(session, alert))
    return items


def _feature_items(session: Session, alert: Alert) -> list[EvidenceItem]:
    bundle = load_bundle()
    event_ids = [int(event_id) for event_id in (alert.event_ids or [])]
    if bundle is None or not event_ids:
        return []
    history = model_events(
        list(
            session.scalars(
                select(Event)
                .where(Event.badge_id == alert.badge_id)
                .order_by(Event.occurred_at, Event.id)
            )
        )
    )
    if not history:
        return []
    scored = score_events(bundle, events_frame(history))
    items: list[EvidenceItem] = []
    for event_id in event_ids:
        if event_id not in scored.index:
            continue
        row = scored.loc[event_id]
        features = {name: float(row[name]) for name in FEATURE_COLUMNS}
        items.append(
            EvidenceItem(
                evidence_id=feature_evidence_id(alert.id, event_id),
                kind="feature",
                summary=(
                    f"IsolationForest features for event {event_id} on alert {alert.id}: "
                    f"score {float(row['score']):.2f}."
                ),
                payload={
                    "alert_id": alert.id,
                    "event_id": event_id,
                    "score": float(row["score"]),
                    "anomaly": bool(row["anomaly"]),
                    "features": features,
                },
            )
        )
    return items


def _baseline_items(session: Session, alert: Alert) -> list[EvidenceItem]:
    baseline = collect_person_baseline(session, alert.badge_id)
    if baseline is None:
        return [
            EvidenceItem(
                evidence_id=baseline_evidence_id(alert.badge_id),
                kind="baseline",
                summary=f"No stored baseline for badge {alert.badge_id}.",
                payload={"badge_id": alert.badge_id, "available": False},
            )
        ]
    return [
        EvidenceItem(
            evidence_id=baseline_evidence_id(alert.badge_id),
            kind="baseline",
            summary=(
                f"Badge {alert.badge_id} has {baseline.event_count} stored swipes, "
                f"denial rate {baseline.denial_rate:.2%}, busiest hour {baseline.busiest_hour}."
            ),
            payload={"available": True, **baseline.model_dump()},
        )
    ]


def _feedback_items(session: Session, alert: Alert) -> list[EvidenceItem]:
    items = [
        EvidenceItem(
            evidence_id=feedback_evidence_id(alert.id),
            kind="feedback",
            summary=(
                f"Alert {alert.id} status is {alert.status}; "
                f"analyst note is {'present' if alert.note else 'absent'}."
            ),
            payload={
                "alert_id": alert.id,
                "status": alert.status,
                "note": alert.note,
                "feedback_reason": alert.feedback_reason,
            },
        )
    ]
    prior = list(
        session.scalars(
            select(Alert)
            .where(
                Alert.badge_id == alert.badge_id,
                Alert.id != alert.id,
                Alert.status != "open",
            )
            .order_by(Alert.occurred_at.desc(), Alert.id.desc())
        )
    )
    for row in prior:
        items.append(
            EvidenceItem(
                evidence_id=prior_feedback_evidence_id(alert.id, row.id),
                kind="feedback",
                summary=(
                    f"Prior alert {row.id} for badge {alert.badge_id} was marked {row.status}."
                ),
                payload={
                    "alert_id": row.id,
                    "status": row.status,
                    "note": row.note,
                    "feedback_reason": row.feedback_reason,
                    "severity": row.severity,
                    "occurred_at": as_utc(row.occurred_at).isoformat(),
                },
            )
        )
    return items
