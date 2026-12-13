"""IsolationForest fit, score, and plain-language explanation.

The forest does not see planted labels. A negative decision_function value is
the sklearn anomaly flag (the contamination offset is already applied).
Model-only alerts also require a feature outside the routine envelope so a
noisy in-sample flag does not page an analyst for an ordinary daytime swipe.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

from detector.config import get_settings
from detector.services.features import FEATURE_COLUMNS, build_features
from detector.site import DENIAL_BURST_MIN, MAX_PLAUSIBLE_SPEED_MPS, STAFFED_START_HOUR, as_utc

CONTAMINATION = 0.08
N_ESTIMATORS = 200
RANDOM_STATE = 42
# decision_function is typically a small number around the offset. This scale
# maps that boundary (0) to a score of 0.50 and strong anomalies toward 1.
SCORE_TEMPERATURE = 0.05


def fit_bundle(
    events: pd.DataFrame,
    *,
    exclude_event_ids: set[int] | None = None,
    train_before: datetime | None = None,
) -> dict:
    """Fit on the training window, leaving confirmed false positives out.

    `train_before` is exclusive. Event ids in `exclude_event_ids` are omitted
    from the matrix only when they fall in that window. They are not
    down-weighted. Feature rows are still built from the full frame, so a
    later swipe can use an excluded swipe as history. The forest never sees
    planted labels.
    """

    if events.empty:
        raise ValueError("Need at least two training-window events to fit IsolationForest")
    features = build_features(events)
    features.index = features.index.map(int)
    excluded = {int(event_id) for event_id in (exclude_event_ids or set())}
    times = pd.to_datetime(events["occurred_at"], utc=True)
    time_by_id = pd.Series(times.to_numpy(), index=events["event_id"].astype(int))
    cutoff = _as_utc_timestamp(train_before) if train_before is not None else None
    fit_ids: list[int] = []
    removed: list[int] = []
    for raw_id in features.index:
        event_id = int(raw_id)
        occurred = _as_utc_timestamp(time_by_id.loc[event_id])
        if cutoff is not None and occurred >= cutoff:
            continue
        if event_id in excluded:
            removed.append(event_id)
            continue
        fit_ids.append(event_id)
    if len(fit_ids) < 2:
        raise ValueError("Need at least two training-window events to fit IsolationForest")
    fit_features = features.loc[fit_ids]
    model = IsolationForest(
        n_estimators=N_ESTIMATORS,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_jobs=1,
        bootstrap=False,
    )
    model.fit(fit_features[FEATURE_COLUMNS].to_numpy(dtype=float))
    fit_times = time_by_id.loc[fit_ids].map(_as_utc_timestamp)
    window_end = cutoff if cutoff is not None else fit_times.max()
    holdout_start = window_end
    return {
        "model": model,
        "reference": _reference(fit_features),
        "feature_names": list(FEATURE_COLUMNS),
        "contamination": CONTAMINATION,
        "n_estimators": N_ESTIMATORS,
        "random_state": RANDOM_STATE,
        "trained_at": datetime.now(UTC).isoformat(),
        "n_events": int(len(fit_ids)),
        "feedback_policy": "exclude",
        "excluded_event_ids": sorted(removed),
        "excluded_event_count": len(removed),
        "window_start": _iso(fit_times.min()),
        "window_end": _iso(window_end),
        "holdout_start": _iso(holdout_start),
        "holdout_end": _iso(time_by_id.map(_as_utc_timestamp).max()),
    }


def score_events(bundle: dict, events: pd.DataFrame) -> pd.DataFrame:
    """Score every event. Index is event_id. Includes the anomaly flag."""

    features = build_features(events)
    matrix = features[FEATURE_COLUMNS].to_numpy(dtype=float)
    decisions = bundle["model"].decision_function(matrix)
    scored = features.copy()
    scored["decision"] = decisions
    scored["score"] = [unit_score(float(value)) for value in decisions]
    scored["anomaly"] = decisions < 0
    scored["candidate"] = _candidate_mask(features).to_numpy()
    return scored


def explain_row(row: pd.Series, reference: dict) -> list[str]:
    """Clauses describing which features sit outside routine traffic."""

    clauses: list[str] = []
    hour = int(row["hour"])
    median_hour = float(reference["hour_median"])
    if hour < 7 or hour >= 19:
        clauses.append(
            f"local hour {hour:02d}:00 is outside the usual 07:00-18:00 movement "
            f"(training median hour {median_hour:.0f})"
        )
    if int(row["weekday"]) >= 5:
        clauses.append("the swipe is on a weekend and the training traffic is weekday movement")
    if float(row["trailing_denials"]) >= 2 and float(row["denial_rate"]) >= 0.5:
        clauses.append(
            "trailing-hour denial rate is "
            f"{float(row['denial_rate']):.0%} "
            f"({int(row['trailing_denials'])} denials)"
        )
    if float(row["travel_speed_mps"]) >= MAX_PLAUSIBLE_SPEED_MPS:
        clauses.append(
            f"implied speed from the previous swipe is {float(row['travel_speed_mps']):.1f} m/s"
        )
    if float(row["prior_granted_visits_to_zone"]) == 0 and float(row["zone_sensitivity"]) >= 2:
        clauses.append(
            "the badge has no earlier grant for this sensitive zone in the loaded history"
        )
    distinct = float(row["distinct_doors_per_hour"])
    usual = float(reference["distinct_doors_p95"])
    if distinct >= 3 and distinct > usual:
        clauses.append(f"{int(distinct)} distinct doors appear in the same local hour")
    return clauses


def corroboration_sentence(score: float, clauses: list[str]) -> str:
    if not clauses:
        return f"IsolationForest agrees with score {score:.2f}."
    return f"IsolationForest agrees with score {score:.2f}: {'; '.join(clauses)}."


def model_only_reasons(score: float, count: int, clauses: list[str]) -> list[str]:
    noun = "swipe" if count == 1 else "swipes"
    lead = (
        f"IsolationForest anomaly score {score:.2f} on {count} {noun} "
        "that did not cross a rule threshold."
    )
    if not clauses:
        return [lead, "The swipe is an outlier on the combined per-badge features."]
    detail = "; ".join(clauses)
    return [lead, detail[0].upper() + detail[1:] + "."]


def unit_score(decision: float) -> float:
    value = 1.0 / (1.0 + math.exp(decision / SCORE_TEMPERATURE))
    return round(min(1.0, max(0.0, value)), 4)


def severity_for_score(score: float) -> str:
    if score >= 0.9:
        return "critical"
    if score >= 0.75:
        return "high"
    if score >= 0.6:
        return "medium"
    return "low"


def save_bundle(bundle: dict) -> Path:
    path = model_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path)
    return path


def load_bundle() -> dict | None:
    path = model_path()
    if not path.exists():
        return None
    loaded = joblib.load(path)
    if not isinstance(loaded, dict) or "model" not in loaded:
        return None
    return loaded


def model_path() -> Path:
    return Path(get_settings().model_path)


def _as_utc_timestamp(value: object) -> pd.Timestamp:
    stamp = pd.Timestamp(value)
    if stamp.tzinfo is None:
        return stamp.tz_localize("UTC")
    return stamp.tz_convert("UTC")


def _iso(value: datetime | pd.Timestamp) -> str:
    if isinstance(value, pd.Timestamp):
        return _as_utc_timestamp(value).to_pydatetime().isoformat()
    return as_utc(value).isoformat()


def _reference(features: pd.DataFrame) -> dict[str, float]:
    return {
        "hour_median": float(features["hour"].median()),
        "denial_rate_p95": float(features["denial_rate"].quantile(0.95)),
        "distinct_doors_p95": float(features["distinct_doors_per_hour"].quantile(0.95)),
        "speed_p95": float(features["travel_speed_mps"].quantile(0.95)),
    }


def _candidate_mask(features: pd.DataFrame) -> pd.Series:
    hour = features["hour"]
    return (
        (hour < STAFFED_START_HOUR)
        | (hour >= 19)
        | (features["weekday"] >= 5)
        | (features["travel_speed_mps"] >= MAX_PLAUSIBLE_SPEED_MPS)
        | (features["trailing_denials"] >= DENIAL_BURST_MIN)
    )
