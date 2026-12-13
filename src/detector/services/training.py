"""Fit IsolationForest on the pre-holdout window and store a model version.

Confirmed false-positive event ids are excluded from the fit. They are not
down-weighted. When none of those events sit in the training window, one fit
is enough and the before and after false-positive rates match.

The holdout rate is alert-level: non-planted events that appear on an access
alert, divided by non-planted events in the last week. The before rate is
measured with those false-positive events still in the fit. The after rate
uses the saved forest, which leaves them out. Rules do not change between
the two passes.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.config import get_settings
from detector.models import Alert, Event, ModelVersion
from detector.services.feedback import false_positive_event_ids
from detector.services.metrics import (
    access_flagged_ids,
    evaluate,
    holdout_start_for,
    metrics_for_window,
)
from detector.services.model import fit_bundle, save_bundle
from detector.services.pipeline import events_frame, model_events, sync_alerts
from detector.site import as_utc

FEEDBACK_POLICY = "exclude"
FEEDBACK_NOTE = (
    "Confirmed false-positive alerts contribute their event ids. Those events "
    "are excluded from the IsolationForest fit when they fall in the training "
    "window. They are not down-weighted. The rows stay in the database, later "
    "swipes can still use them as history, and rules do not read the feedback."
)


class TrainingError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def run_training(session: Session) -> dict:
    """Fit, rescore, record a version, and return the metrics payload."""

    settings = get_settings()
    occupants = model_events(
        list(session.scalars(select(Event).order_by(Event.occurred_at, Event.id)))
    )
    if len(occupants) < settings.min_train_events:
        raise TrainingError(
            f"Need at least {settings.min_train_events} non-guard events to train; "
            f"found {len(occupants)}."
        )
    cutoff = holdout_start_for([event.occurred_at for event in occupants])
    excluded = false_positive_event_ids(session)
    excluded_in_window = {
        event.id
        for event in occupants
        if event.id in excluded and as_utc(event.occurred_at) < cutoff
    }
    usable = sum(
        1 for event in occupants if as_utc(event.occurred_at) < cutoff and event.id not in excluded
    )
    if usable < 2:
        raise TrainingError(
            "The last seven days are held out. Need at least 2 earlier non-guard "
            f"events after removing confirmed false positives; found {usable}."
        )

    frame = events_frame(occupants)
    try:
        baseline = fit_bundle(frame, exclude_event_ids=set(), train_before=cutoff)
    except ValueError as exc:
        raise TrainingError(str(exc)) from exc
    save_bundle(baseline)
    sync_alerts(session)
    before_rate = _holdout_rate(session, cutoff)

    if excluded_in_window:
        try:
            bundle = fit_bundle(frame, exclude_event_ids=excluded, train_before=cutoff)
        except ValueError as exc:
            raise TrainingError(str(exc)) from exc
        save_bundle(bundle)
        sync_alerts(session)
        after_rate = _holdout_rate(session, cutoff)
    else:
        bundle = baseline
        after_rate = before_rate

    bundle["false_positive_rate_before_feedback"] = before_rate
    bundle["false_positive_rate_after_feedback"] = after_rate
    bundle["feedback_policy"] = FEEDBACK_POLICY
    save_bundle(bundle)
    metrics = evaluate(session)
    if metrics is None:
        raise TrainingError("Model was saved but metrics could not be read")
    _record_version(session, bundle, metrics)
    return metrics


def _holdout_rate(session: Session, cutoff: datetime) -> float:
    events = list(session.scalars(select(Event)))
    alerts = list(session.scalars(select(Alert)))
    flagged = access_flagged_ids(alerts)
    window = metrics_for_window(events, flagged, start=cutoff, end=None)
    return float(window["false_positive_rate"])


def _record_version(session: Session, bundle: dict, metrics: dict) -> ModelVersion:
    row = ModelVersion(
        trained_at=_parse_time(bundle["trained_at"]),
        window_start=_parse_time(bundle["window_start"]),
        window_end=_parse_time(bundle["window_end"]),
        holdout_start=_parse_time(bundle["holdout_start"]),
        holdout_end=_parse_time(bundle["holdout_end"]),
        parameters={
            "algorithm": "IsolationForest",
            "contamination": bundle["contamination"],
            "n_estimators": bundle["n_estimators"],
            "random_state": bundle["random_state"],
            "feedback_policy": FEEDBACK_POLICY,
            "feedback_note": FEEDBACK_NOTE,
            "excluded_event_ids": list(bundle.get("excluded_event_ids") or []),
            "features": list(bundle.get("feature_names") or []),
        },
        metrics=_json_ready(metrics),
        training_events=int(bundle["n_events"]),
        excluded_event_count=int(bundle.get("excluded_event_count") or 0),
    )
    session.add(row)
    session.flush()
    return row


def _parse_time(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        return as_utc(value)
    return as_utc(datetime.fromisoformat(value))


def _json_ready(value: object) -> object:
    if isinstance(value, datetime):
        return as_utc(value).isoformat()
    if isinstance(value, dict):
        return {str(key): _json_ready(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_ready(item) for item in value]
    return value
