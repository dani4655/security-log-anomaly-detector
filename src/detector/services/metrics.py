"""Event-level precision, recall, and F1 against planted labels."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from detector.domain import PATROL_DETECTORS
from detector.models import Alert, Event
from detector.services.kafka_metrics import kafka_snapshot
from detector.services.model import load_bundle

EVALUATION_NOTE = (
    "Precision, recall, and F1 are event-level scores against planted labels "
    "on the events stored in this database. A planted event counts as detected "
    "when its id appears on an access alert. Patrol-quality alerts are not "
    "access detections and are left out of this score. The forest is fit on "
    "the non-guard events, so this is an in-sample check that the detector "
    "recovers known cases, not a held-out evaluation on a live building."
)


def prf(
    true_positives: int, false_positives: int, false_negatives: int
) -> tuple[float, float, float]:
    precision = (
        true_positives / (true_positives + false_positives)
        if true_positives + false_positives
        else 0.0
    )
    recall = (
        true_positives / (true_positives + false_negatives)
        if true_positives + false_negatives
        else 0.0
    )
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return (round(precision, 4), round(recall, 4), round(f1, 4))


def evaluate(session: Session) -> dict | None:
    """Return metrics for the current alerts, or None when no model has been fit."""

    bundle = load_bundle()
    if bundle is None:
        return None
    events = list(session.scalars(select(Event)))
    alerts = list(session.scalars(select(Alert)))
    flagged: set[int] = set()
    for alert in alerts:
        if set(alert.detectors or []) <= PATROL_DETECTORS and alert.detectors:
            continue
        for event_id in alert.event_ids or []:
            flagged.add(int(event_id))
    planted = {event.id for event in events if event.planted_anomaly}
    true_positives = planted & flagged
    false_positives = flagged - planted
    false_negatives = planted - flagged
    precision, recall, f1 = prf(len(true_positives), len(false_positives), len(false_negatives))

    by_type: dict[str, dict[str, float | int]] = {}
    names = sorted(
        {event.anomaly_type for event in events if event.planted_anomaly and event.anomaly_type}
    )
    for name in names:
        ids = {event.id for event in events if event.anomaly_type == name}
        detected = len(ids & flagged)
        total = len(ids)
        by_type[name] = {
            "planted": total,
            "detected": detected,
            "recall": round(detected / total, 4) if total else 0.0,
        }

    trained_at = bundle.get("trained_at")
    parsed = datetime.fromisoformat(trained_at) if isinstance(trained_at, str) else None
    alert_count = session.scalar(select(func.count()).select_from(Alert)) or 0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "true_positives": len(true_positives),
        "false_positives": len(false_positives),
        "false_negatives": len(false_negatives),
        "planted_events": len(planted),
        "flagged_events": len(flagged),
        "total_events": len(events),
        "alert_count": int(alert_count),
        "by_type": by_type,
        "model_trained": True,
        "trained_at": parsed,
        "training_events": bundle.get("n_events"),
        "contamination": bundle.get("contamination"),
        "features": bundle.get("feature_names"),
        "evaluation_note": EVALUATION_NOTE,
        **kafka_snapshot(session),
    }
