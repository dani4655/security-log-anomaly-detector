"""Population stability index of recent swipes against the active model.

The reference window is the non-guard log the forest was fit on. The recent
window is every non-guard swipe at or after that window's end. Guards stay
out, matching the fit. Anomaly-score PSI uses a holdout-length zone-grant
count so a badge's age is not scored as drift. This compares synthetic
windows. Nothing here is deployed.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.models import DriftCheck, Event, ModelVersion
from detector.services.features import FEATURE_COLUMNS, build_features, prior_zone_grants_within
from detector.services.metrics import HOLDOUT_DAYS
from detector.services.model import (
    CONTAMINATION,
    N_ESTIMATORS,
    RANDOM_STATE,
    load_bundle,
    unit_score,
)
from detector.services.pipeline import events_frame, model_events
from detector.services.prometheus_metrics import (
    DRIFT_RECENT_SAMPLES,
    DRIFT_REFERENCE_SAMPLES,
    FEATURE_PSI,
)
from detector.site import as_utc, to_local

WARN_THRESHOLD = 0.1
DRIFT_THRESHOLD = 0.25
SHARE_FLOOR = 1e-6
MIN_SAMPLE = 30
PSI_DECIMALS = 6

DRIFT_FEATURES = (
    "hour_of_day",
    "door_frequency",
    "zone_frequency",
    "events_per_badge_per_hour",
    "anomaly_score",
)
RATE_BINS = ("1", "2", "3", "4-5", "6-10", "11+")
SCORE_EDGES = (
    (0.0, 0.2, "[0.0,0.2)"),
    (0.2, 0.4, "[0.2,0.4)"),
    (0.4, 0.6, "[0.4,0.6)"),
    (0.6, 0.8, "[0.6,0.8)"),
    (0.8, 1.0000001, "[0.8,1.0]"),
)
_STATUS_RANK = {"ok": 0, "warn": 1, "drift": 2}

DRIFT_NOTE = (
    "Population stability index compares the recent window to the active "
    "model's training window. Reference events are non-guard swipes from "
    "window_start up to window_end, the rows the forest was fit on. Recent "
    "events are non-guard swipes at or after window_end. PSI is the sum over "
    "bins of (recent_share - reference_share) * ln(recent_share / reference_share). "
    "A bin that is empty on both sides is dropped. A share of 0 is floored at "
    "1e-6 and both sides are renormalized, so a new door or hour stays finite. "
    "Status is ok below 0.1, warn from 0.1 up to but not including 0.25, and "
    "drift at 0.25 or higher. The payload status is the worst feature. "
    "hour_of_day uses the 24 America/Chicago hours. door_frequency and "
    "zone_frequency use categories seen in either window. "
    "events_per_badge_per_hour bins swipe counts in each badge-hour as "
    "1, 2, 3, 4-5, 6-10, and 11+, and its sample size is the number of "
    "badge-hour buckets. anomaly_score uses bins [0.0,0.2), [0.2,0.4), "
    "[0.4,0.6), [0.6,0.8), and [0.8,1.0]. The production alert score counts "
    "lifetime grants to a zone. That total grows as a badge ages, so a later "
    "week scores higher even when the hour, door, and zone mix is unchanged. "
    f"The PSI score replaces that column with grants to the same zone in the "
    f"previous {HOLDOUT_DAYS} days, fits IsolationForest with the active model's "
    "hyperparameters on the training window, and scores both windows with that "
    "one model. The other feature columns are unchanged. Alert text still uses "
    "the production score. Fewer than "
    "30 samples on a side sets limited_sample; the status is still the PSI band. "
    "An empty side has null PSI and status ok. Guards are omitted. "
    "GET /model/drift stores one drift_checks row per feature. Prometheus "
    "scrapes do not write that table. This checks the synthetic log. "
    "Nothing in this service is deployed."
)


def population_stability_index(
    expected: Mapping[str, float],
    actual: Mapping[str, float],
) -> float:
    """PSI of `actual` against `expected`.

    Returns 0.0 when either side has no positive mass. Bins that are zero on
    both sides are ignored. A one-sided zero is floored at `SHARE_FLOOR`
    before the shares are renormalized.
    """

    keys = sorted(
        {
            key
            for key in set(expected) | set(actual)
            if float(expected.get(key, 0.0) or 0.0) > 0 or float(actual.get(key, 0.0) or 0.0) > 0
        }
    )
    if not keys:
        return 0.0
    expected_counts = np.array([float(expected.get(key, 0.0) or 0.0) for key in keys], dtype=float)
    actual_counts = np.array([float(actual.get(key, 0.0) or 0.0) for key in keys], dtype=float)
    if expected_counts.sum() <= 0 or actual_counts.sum() <= 0:
        return 0.0
    expected_share = expected_counts / expected_counts.sum()
    actual_share = actual_counts / actual_counts.sum()
    expected_share = np.maximum(expected_share, SHARE_FLOOR)
    actual_share = np.maximum(actual_share, SHARE_FLOOR)
    expected_share = expected_share / expected_share.sum()
    actual_share = actual_share / actual_share.sum()
    return float(np.sum((actual_share - expected_share) * np.log(actual_share / expected_share)))


def status_for(psi: float) -> str:
    """Map a PSI value to ok, warn, or drift. The upper edge of each band is inclusive."""

    if psi >= DRIFT_THRESHOLD:
        return "drift"
    if psi >= WARN_THRESHOLD:
        return "warn"
    return "ok"


def compute_drift(session: Session, *, persist: bool) -> dict | None:
    """Score the stored log against the active bundle.

    Returns None when no model file is loaded. `persist` writes `drift_checks`
    and is reserved for `GET /model/drift`.
    """

    bundle = load_bundle()
    if bundle is None:
        return None
    events = model_events(
        list(session.scalars(select(Event).order_by(Event.occurred_at, Event.id)))
    )
    window_start = _parse_time(bundle.get("window_start"))
    window_end = _parse_time(bundle.get("window_end"))
    reference = _between(events, window_start, window_end)
    recent = _on_or_after(events, window_end)
    scores = _scores(bundle, events)
    reference_scores = [scores[event.id] for event in reference if event.id in scores]
    recent_scores = [scores[event.id] for event in recent if event.id in scores]
    reference_rates = _rate_counts(reference)
    recent_rates = _rate_counts(recent)
    features = [
        _feature(
            "hour_of_day",
            _hour_counts(reference),
            _hour_counts(recent),
            len(reference),
            len(recent),
        ),
        _feature(
            "door_frequency",
            _label_counts(reference, "door_id"),
            _label_counts(recent, "door_id"),
            len(reference),
            len(recent),
        ),
        _feature(
            "zone_frequency",
            _label_counts(reference, "zone"),
            _label_counts(recent, "zone"),
            len(reference),
            len(recent),
        ),
        _feature(
            "events_per_badge_per_hour",
            reference_rates,
            recent_rates,
            int(sum(reference_rates.values())),
            int(sum(recent_rates.values())),
        ),
        _feature(
            "anomaly_score",
            _score_counts(reference_scores),
            _score_counts(recent_scores),
            len(reference_scores),
            len(recent_scores),
        ),
    ]
    version = session.scalar(select(ModelVersion).order_by(ModelVersion.id.desc()).limit(1))
    recent_end = max((as_utc(event.occurred_at) for event in recent), default=None)
    payload = {
        "status": _worst(feature["status"] for feature in features),
        "thresholds": {"warn": WARN_THRESHOLD, "drift": DRIFT_THRESHOLD},
        "model_version_id": None if version is None else int(version.id),
        "trained_at": _parse_time(bundle.get("trained_at")),
        "reference": {
            "start": window_start,
            "end": window_end,
            "samples": len(reference),
        },
        "recent": {
            "start": window_end,
            "end": recent_end,
            "samples": len(recent),
        },
        "features": features,
        "note": DRIFT_NOTE,
    }
    _publish_gauges(payload)
    if persist:
        _persist(session, payload)
    return payload


def publish_drift_gauges(session: Session) -> None:
    """Refresh PSI gauges from the database. Does not write drift_checks."""

    payload = compute_drift(session, persist=False)
    if payload is None:
        for feature in DRIFT_FEATURES:
            FEATURE_PSI.labels(feature=feature).set(0)
        DRIFT_REFERENCE_SAMPLES.set(0)
        DRIFT_RECENT_SAMPLES.set(0)


def _feature(
    name: str,
    expected: Mapping[str, float],
    actual: Mapping[str, float],
    reference_samples: int,
    recent_samples: int,
) -> dict:
    limited = reference_samples < MIN_SAMPLE or recent_samples < MIN_SAMPLE
    if reference_samples == 0 or recent_samples == 0:
        return {
            "feature": name,
            "psi": None,
            "status": "ok",
            "reference_samples": reference_samples,
            "recent_samples": recent_samples,
            "limited_sample": True,
        }
    shown = round(population_stability_index(expected, actual), PSI_DECIMALS)
    if shown == 0:
        shown = 0.0
    return {
        "feature": name,
        "psi": shown,
        "status": status_for(shown),
        "reference_samples": reference_samples,
        "recent_samples": recent_samples,
        "limited_sample": limited,
    }


def _publish_gauges(payload: dict) -> None:
    for feature in payload["features"]:
        value = 0.0 if feature["psi"] is None else float(feature["psi"])
        FEATURE_PSI.labels(feature=feature["feature"]).set(value)
    DRIFT_REFERENCE_SAMPLES.set(payload["reference"]["samples"])
    DRIFT_RECENT_SAMPLES.set(payload["recent"]["samples"])


def _persist(session: Session, payload: dict) -> None:
    checked_at = datetime.now(UTC)
    reference = payload["reference"]
    recent = payload["recent"]
    for feature in payload["features"]:
        session.add(
            DriftCheck(
                checked_at=checked_at,
                model_version_id=payload["model_version_id"],
                feature=feature["feature"],
                psi=feature["psi"],
                status=feature["status"],
                reference_samples=feature["reference_samples"],
                recent_samples=feature["recent_samples"],
                reference_start=reference["start"],
                reference_end=reference["end"],
                recent_start=recent["start"],
                recent_end=recent["end"],
            )
        )
    session.flush()


def _scores(bundle: dict, events: list[Event]) -> dict[int, float]:
    """Score both windows with one forest on a fixed-window zone-grant count.

    The production model is left unchanged. Training rows are in-sample for
    this drift forest and recent rows are not. On a stationary prior that gap
    stays inside the ok band.
    """

    if not events:
        return {}
    frame = events_frame(events)
    features = build_features(frame)
    features.index = features.index.map(int)
    grants = prior_zone_grants_within(frame, pd.Timedelta(days=HOLDOUT_DAYS))
    features["prior_granted_visits_to_zone"] = grants.reindex(features.index).to_numpy(dtype=float)
    reference_ids = [event.id for event in _between(events, *_window_bounds(bundle))]
    if len(reference_ids) < 2:
        return {}
    forest = IsolationForest(
        n_estimators=int(bundle.get("n_estimators", N_ESTIMATORS)),
        contamination=float(bundle.get("contamination", CONTAMINATION)),
        random_state=int(bundle.get("random_state", RANDOM_STATE)),
        n_jobs=1,
        bootstrap=False,
    )
    forest.fit(features.loc[reference_ids, FEATURE_COLUMNS].to_numpy(dtype=float))
    decisions = forest.decision_function(features[FEATURE_COLUMNS].to_numpy(dtype=float))
    return {
        int(event_id): unit_score(float(decision))
        for event_id, decision in zip(features.index, decisions, strict=True)
    }


def _window_bounds(bundle: dict) -> tuple[datetime | None, datetime | None]:
    return _parse_time(bundle.get("window_start")), _parse_time(bundle.get("window_end"))


def _between(events: list[Event], start: datetime | None, end: datetime | None) -> list[Event]:
    if start is None or end is None:
        return []
    chosen = []
    for event in events:
        occurred = as_utc(event.occurred_at)
        if start <= occurred < end:
            chosen.append(event)
    return chosen


def _on_or_after(events: list[Event], start: datetime | None) -> list[Event]:
    if start is None:
        return []
    return [event for event in events if as_utc(event.occurred_at) >= start]


def _hour_counts(events: list[Event]) -> dict[str, float]:
    counts = {f"{hour:02d}": 0.0 for hour in range(24)}
    for event in events:
        counts[f"{to_local(event.occurred_at).hour:02d}"] += 1.0
    return counts


def _label_counts(events: list[Event], attribute: str) -> dict[str, float]:
    counts: dict[str, float] = {}
    for event in events:
        label = str(getattr(event, attribute))
        counts[label] = counts.get(label, 0.0) + 1.0
    return counts


def _rate_counts(events: list[Event]) -> dict[str, float]:
    buckets: dict[tuple[str, datetime], int] = {}
    for event in events:
        local = to_local(event.occurred_at).replace(minute=0, second=0, microsecond=0)
        key = (event.badge_id, local)
        buckets[key] = buckets.get(key, 0) + 1
    counts = {label: 0.0 for label in RATE_BINS}
    for count in buckets.values():
        counts[_rate_bin(count)] += 1.0
    return counts


def _rate_bin(count: int) -> str:
    if count <= 1:
        return "1"
    if count == 2:
        return "2"
    if count == 3:
        return "3"
    if count <= 5:
        return "4-5"
    if count <= 10:
        return "6-10"
    return "11+"


def _score_counts(scores: list[float]) -> dict[str, float]:
    counts = {label: 0.0 for _, _, label in SCORE_EDGES}
    for score in scores:
        counts[_score_bin(score)] += 1.0
    return counts


def _score_bin(score: float) -> str:
    for low, high, label in SCORE_EDGES:
        if low <= score < high:
            return label
    return SCORE_EDGES[-1][2]


def _worst(statuses) -> str:
    chosen = "ok"
    for status in statuses:
        if _STATUS_RANK[status] > _STATUS_RANK[chosen]:
            chosen = status
    return chosen


def _parse_time(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return as_utc(value)
    if isinstance(value, str):
        return as_utc(datetime.fromisoformat(value))
    return None
