"""Compare recent occupant traffic with the active model's training window.

The reference side is every non-guard event in ``[window_start, window_end)``.
The recent side is every non-guard event at or after ``window_end``. Guards
stay out, matching the forest. ``GET /model/drift`` stores one ``drift_checks``
row per feature. ``GET /metrics`` recomputes the same PSI and does not write.
"""

from __future__ import annotations

import logging
from collections import Counter
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.models import DriftCheck, Event, ModelVersion
from detector.services.model import load_bundle, score_events
from detector.services.pipeline import events_frame
from detector.services.psi import (
    BADGE_HOUR_BINS,
    FEATURE_DESCRIPTIONS,
    MIN_SAMPLES,
    PSI_DRIFT_AT,
    PSI_WARN_AT,
    SCORE_BINS,
    badge_hour_bin,
    is_reliable,
    psi_from_binned_values,
    psi_from_labels,
    score_bin,
    status_for_psi,
)
from detector.site import as_utc, to_local

logger = logging.getLogger(__name__)

DRIFT_NOTE = (
    "Population Stability Index compares occupant events at or after the "
    "active model's training-window end with occupant events inside that "
    "window. Guards are left out, the same way they are left out of the "
    "forest. PSI below 0.1 is ok, PSI from 0.1 up to but not including 0.25 "
    "is warn, and PSI of 0.25 or more is drift. A bin that is empty on one "
    "side is floored to 1e-6 before the shares are normalized, so the log "
    "stays finite. Bins that are empty on both sides are omitted. reliable "
    "is false when either window has fewer than 30 events. The status is "
    "still computed from PSI. The DetectorDrift alert also requires both "
    "windows to have at least 30 events. This is a check on the stored "
    "synthetic log, not a live building."
)

_STATUS_RANK = {"ok": 0, "warn": 1, "drift": 2}


def measure_drift(session: Session, *, persist: bool = False) -> dict | None:
    """Return the drift report, or None when no model file is loaded."""

    bundle = load_bundle()
    if bundle is None:
        return None
    version = session.scalar(select(ModelVersion).order_by(ModelVersion.id.desc()))
    if version is not None:
        window_start = as_utc(version.window_start)
        window_end = as_utc(version.window_end)
        version_id: int | None = version.id
        trained_at: datetime | None = as_utc(version.trained_at)
    else:
        window_start = _coerce_time(bundle.get("window_start"))
        window_end = _coerce_time(bundle.get("window_end"))
        version_id = None
        trained_at = _coerce_time(bundle.get("trained_at"))

    occupants = [
        event
        for event in session.scalars(select(Event).order_by(Event.occurred_at, Event.id))
        if event.person_type != "guard"
    ]
    reference, recent = _split(occupants, window_start, window_end)
    scores = _scores(bundle, occupants)
    features = [
        _labeled_feature("hour_of_day", reference, recent, _hour_label),
        _labeled_feature("door_frequency", reference, recent, lambda event: event.door_id),
        _labeled_feature("zone_frequency", reference, recent, lambda event: event.zone),
        _values_feature(
            "events_per_badge_per_hour",
            _badge_hour_values(reference),
            _badge_hour_values(recent),
            lambda value: badge_hour_bin(value),
            BADGE_HOUR_BINS,
        ),
        _values_feature(
            "anomaly_score",
            _score_values(reference, scores),
            _score_values(recent, scores),
            score_bin,
            SCORE_BINS,
        ),
    ]
    ranked = [feature["status"] for feature in features if feature["psi"] is not None]
    status = max(ranked, key=lambda name: _STATUS_RANK[name]) if ranked else "ok"
    report = {
        "model_version_id": version_id,
        "trained_at": trained_at,
        "window_start": window_start,
        "window_end": window_end,
        "recent_start": window_end,
        "recent_end": as_utc(recent[-1].occurred_at) if recent else None,
        "reference_samples": len(reference),
        "recent_samples": len(recent),
        "min_samples": MIN_SAMPLES,
        "thresholds": {"ok_below": PSI_WARN_AT, "drift_at": PSI_DRIFT_AT},
        "status": status,
        "reliable": is_reliable(len(reference), len(recent)),
        "features": features,
        "note": DRIFT_NOTE,
    }
    if persist:
        _persist(session, report)
    return report


def _split(
    occupants: list[Event],
    window_start: datetime | None,
    window_end: datetime | None,
) -> tuple[list[Event], list[Event]]:
    if window_start is None or window_end is None:
        return [], []
    start = as_utc(window_start)
    end = as_utc(window_end)
    reference: list[Event] = []
    recent: list[Event] = []
    for event in occupants:
        occurred = as_utc(event.occurred_at)
        if start <= occurred < end:
            reference.append(event)
        elif occurred >= end:
            recent.append(event)
    return reference, recent


def _scores(bundle: dict, occupants: list[Event]) -> dict[int, float]:
    if not occupants:
        return {}
    try:
        scored = score_events(bundle, events_frame(occupants))
    except Exception:
        logger.exception("anomaly-score drift was skipped")
        return {}
    return {int(event_id): float(value) for event_id, value in scored["score"].items()}


def _hour_label(event: Event) -> str:
    return f"{to_local(event.occurred_at).hour:02d}"


def _badge_hour_values(events: list[Event]) -> list[float]:
    keys: list[tuple[str, str, int]] = []
    for event in events:
        local = to_local(event.occurred_at)
        keys.append((event.badge_id, local.date().isoformat(), local.hour))
    totals = Counter(keys)
    return [float(totals[key]) for key in keys]


def _score_values(events: list[Event], scores: dict[int, float]) -> list[float]:
    return [scores[event.id] for event in events if event.id in scores]


def _labeled_feature(name: str, reference: list[Event], recent: list[Event], label) -> dict:
    return _finish(
        name,
        len(reference),
        len(recent),
        lambda: psi_from_labels(
            [label(event) for event in reference],
            [label(event) for event in recent],
        ),
    )


def _values_feature(name: str, reference: list[float], recent: list[float], bin_of, bins) -> dict:
    return _finish(
        name,
        len(reference),
        len(recent),
        lambda: psi_from_binned_values(reference, recent, bin_of, bins),
    )


def _finish(name: str, reference_samples: int, recent_samples: int, compute) -> dict:
    reliable = is_reliable(reference_samples, recent_samples)
    if reference_samples == 0 or recent_samples == 0:
        psi = None
        status = "ok"
        reliable = False
    else:
        psi = round(max(0.0, float(compute())), 4)
        status = status_for_psi(psi)
    return {
        "feature": name,
        "description": FEATURE_DESCRIPTIONS[name],
        "psi": psi,
        "status": status,
        "reference_samples": reference_samples,
        "recent_samples": recent_samples,
        "reliable": reliable,
    }


def _persist(session: Session, report: dict) -> None:
    checked_at = datetime.now(UTC)
    for feature in report["features"]:
        session.add(
            DriftCheck(
                checked_at=checked_at,
                model_version_id=report["model_version_id"],
                feature=feature["feature"],
                psi=feature["psi"],
                status=feature["status"],
                reference_samples=feature["reference_samples"],
                recent_samples=feature["recent_samples"],
                window_start=report["window_start"],
                window_end=report["window_end"],
                recent_start=report["recent_start"],
                recent_end=report["recent_end"],
            )
        )
    session.flush()


def _coerce_time(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return as_utc(value)
    if isinstance(value, str):
        return as_utc(datetime.fromisoformat(value))
    return None
