"""Event-level precision, recall, and F1 against planted labels.

The forest is fit on non-guard events before the last seven days. `in_sample`
scores that earlier window. `holdout` scores the last week. Top-level
precision, recall, and F1 still cover every stored event.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from detector.domain import PATROL_DETECTORS
from detector.models import Alert, Event
from detector.services.kafka_metrics import kafka_snapshot
from detector.services.model import load_bundle
from detector.site import as_utc

HOLDOUT_DAYS = 7

EVALUATION_NOTE = (
    "Precision, recall, and F1 on the top-level fields are event-level scores "
    "against planted labels on every stored event. in-sample is that score "
    "for events before holdout_start. holdout is the last seven days of the "
    "non-guard log, and the forest is fit only on the earlier events. "
    "A planted event counts as detected when its id appears on an access alert. "
    "Patrol-quality alerts are not access detections and are left out of this "
    "score. When a window has no planted events, or no flagged events, "
    "precision and recall are 0 because the denominator is empty. "
    "false_positive_rate_before_feedback and false_positive_rate_after_feedback "
    "are the holdout alert-level rates saved at the last train: non-planted "
    "events on an access alert, divided by non-planted holdout events. Before "
    "includes confirmed false-positive events in the fit. After excludes them. "
    "They are not down-weighted. Rules do not read that feedback. Suppressed "
    "alerts stay in this score. This is a check on the synthetic log, not a "
    "live building."
)


def holdout_start_for(timestamps: list[datetime]) -> datetime:
    """Exclusive end of the training window: seven days before the latest event."""

    if not timestamps:
        raise ValueError("Cannot split an empty log")
    latest = max(as_utc(stamp) for stamp in timestamps)
    return latest - timedelta(days=HOLDOUT_DAYS)


def access_flagged_ids(alerts: list[Alert]) -> set[int]:
    """Event ids on access alerts. Patrol-quality alerts are left out."""

    flagged: set[int] = set()
    for alert in alerts:
        if set(alert.detectors or []) <= PATROL_DETECTORS and alert.detectors:
            continue
        for event_id in alert.event_ids or []:
            flagged.add(int(event_id))
    return flagged


def metrics_for_window(
    events: list[Event],
    flagged: set[int],
    *,
    start: datetime | None,
    end: datetime | None,
) -> dict:
    """Score events with `start <= occurred_at < end`.

    A missing bound is open. The training window uses `end=holdout_start`
    and no start. The holdout uses `start=holdout_start` and no end.
    """

    chosen: list[Event] = []
    for event in events:
        occurred = as_utc(event.occurred_at)
        if start is not None and occurred < as_utc(start):
            continue
        if end is not None and occurred >= as_utc(end):
            continue
        chosen.append(event)
    planted = {event.id for event in chosen if event.planted_anomaly}
    window_flagged = {event.id for event in chosen if event.id in flagged}
    true_positives = planted & window_flagged
    false_positives = window_flagged - planted
    false_negatives = planted - window_flagged
    precision, recall, f1 = prf(len(true_positives), len(false_positives), len(false_negatives))
    negatives = [event for event in chosen if not event.planted_anomaly]
    rate = round(len(false_positives) / len(negatives), 4) if negatives else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "true_positives": len(true_positives),
        "false_positives": len(false_positives),
        "false_negatives": len(false_negatives),
        "planted_events": len(planted),
        "flagged_events": len(window_flagged),
        "false_positive_rate": rate,
    }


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
    flagged = access_flagged_ids(alerts)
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
    holdout_start = _bundle_time(bundle.get("holdout_start"))
    if holdout_start is None:
        occupant_times = [
            event.occurred_at for event in events if event.person_type != "guard"
        ] or [event.occurred_at for event in events]
        holdout_start = holdout_start_for(occupant_times) if occupant_times else parsed
    if holdout_start is None:
        return None
    in_sample = metrics_for_window(events, flagged, start=None, end=holdout_start)
    holdout = metrics_for_window(events, flagged, start=holdout_start, end=None)
    before = bundle.get("false_positive_rate_before_feedback")
    after = bundle.get("false_positive_rate_after_feedback")
    if before is None:
        before = holdout["false_positive_rate"]
    if after is None:
        after = holdout["false_positive_rate"]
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
        "in_sample": in_sample,
        "holdout": holdout,
        "false_positive_rate_before_feedback": float(before),
        "false_positive_rate_after_feedback": float(after),
        "holdout_start": holdout_start,
        "feedback_policy": bundle.get("feedback_policy", "exclude"),
        "excluded_event_count": int(bundle.get("excluded_event_count") or 0),
        **kafka_snapshot(session),
    }


def _bundle_time(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return as_utc(value)
    if isinstance(value, str):
        return as_utc(datetime.fromisoformat(value))
    return None
