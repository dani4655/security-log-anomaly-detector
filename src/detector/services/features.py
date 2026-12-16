"""Per-swipe features for IsolationForest.

The model matrix is `FEATURE_COLUMNS`. `trailing_denials` is computed beside
the denial rate so the pipeline can tell a single misread from a burst, and
it is not a model input.
"""

from __future__ import annotations

from collections import deque

import pandas as pd

from detector.site import DENIAL_BURST_MIN, SENSITIVITY_RANK, SITE_TIMEZONE, distance_m

FEATURE_COLUMNS = [
    "hour",
    "weekday",
    "zone_sensitivity",
    "denial_rate",
    "distinct_doors_per_hour",
    "travel_speed_mps",
    "prior_granted_visits_to_zone",
]

HELPER_COLUMNS = ["trailing_denials"]


def build_features(events: pd.DataFrame) -> pd.DataFrame:
    """Return one feature row per input event, indexed by `event_id`."""

    empty_columns = FEATURE_COLUMNS + HELPER_COLUMNS
    if events.empty:
        return pd.DataFrame(columns=empty_columns)

    work = events.copy()
    work["occurred_at"] = pd.to_datetime(work["occurred_at"], utc=True)
    local = work["occurred_at"].dt.tz_convert(SITE_TIMEZONE)
    features = pd.DataFrame(index=work.index)
    features["event_id"] = work["event_id"].astype(int)
    features["hour"] = local.dt.hour.astype(float)
    features["weekday"] = local.dt.day_of_week.astype(float)
    features["zone_sensitivity"] = work["zone_sensitivity"].map(SENSITIVITY_RANK).astype(float)
    features["hour_bucket"] = local.dt.floor("h")
    features["distinct_doors_per_hour"] = (
        work.assign(hour_bucket=features["hour_bucket"])
        .groupby(["badge_id", "hour_bucket"])["door_id"]
        .transform("nunique")
        .astype(float)
    )

    denial_rate = pd.Series(0.0, index=work.index, dtype=float)
    trailing = pd.Series(0.0, index=work.index, dtype=float)
    speed = pd.Series(0.0, index=work.index, dtype=float)
    prior = pd.Series(0.0, index=work.index, dtype=float)

    for _, group in work.groupby("badge_id", sort=False):
        ordered = group.sort_values(["occurred_at", "event_id"])
        labels = ordered.index.to_list()
        times = list(ordered["occurred_at"])
        denied = [result == "denied" for result in ordered["result"]]
        doors = list(ordered["door_id"])
        zones = list(ordered["zone"])
        results = list(ordered["result"])

        rates, counts = _trailing_denials(times, denied)
        denial_rate.loc[labels] = rates
        trailing.loc[labels] = counts
        speed.loc[labels] = _speeds(times, doors)
        prior.loc[labels] = _prior_grants(zones, results)

    features["denial_rate"] = denial_rate
    features["trailing_denials"] = trailing
    features["travel_speed_mps"] = speed
    features["prior_granted_visits_to_zone"] = prior
    features = features.set_index("event_id", drop=True)
    return features[empty_columns]


def _trailing_denials(
    times: list[pd.Timestamp],
    denied: list[bool],
) -> tuple[list[float], list[float]]:
    rates: list[float] = []
    counts: list[float] = []
    left = 0
    window_denials = 0
    for index, moment in enumerate(times):
        window_denials += int(denied[index])
        window_start = moment - pd.Timedelta(hours=1)
        while times[left] < window_start:
            window_denials -= int(denied[left])
            left += 1
        size = index - left + 1
        rate = window_denials / size
        # A single misread is common. Cap it so it does not outrank a real burst
        # or a weekend swipe in the forest. At the burst threshold the raw rate stands.
        if window_denials < DENIAL_BURST_MIN:
            rate = min(rate, 0.2)
        rates.append(rate)
        counts.append(float(window_denials))
    return rates, counts


def _speeds(times: list[pd.Timestamp], doors: list[str]) -> list[float]:
    speeds = [0.0]
    for index in range(1, len(times)):
        if doors[index] == doors[index - 1]:
            speeds.append(0.0)
            continue
        elapsed = (times[index] - times[index - 1]).total_seconds()
        distance = distance_m(doors[index - 1], doors[index])
        if distance is None or elapsed <= 0:
            speeds.append(0.0)
            continue
        speeds.append(distance / max(elapsed, 1.0))
    return speeds


def _prior_grants(zones: list[str], results: list[str]) -> list[float]:
    seen: dict[str, int] = {}
    priors: list[float] = []
    for zone, result in zip(zones, results, strict=True):
        priors.append(float(seen.get(zone, 0)))
        if result == "granted":
            seen[zone] = seen.get(zone, 0) + 1
    return priors


def prior_zone_grants_within(events: pd.DataFrame, window: pd.Timedelta) -> pd.Series:
    """Count earlier grants to this zone inside `window`, indexed by event_id.

    `prior_granted_visits_to_zone` is a lifetime total, so it rises as a badge
    ages even when the visit rate does not. This count stays on one scale
    across two periods of the same behavior. The current swipe is excluded.
    A grant exactly `window` ago still counts. Other zones and denials do not.
    """

    if events.empty:
        return pd.Series(dtype=float)
    counts: dict[int, float] = {}
    work = events.copy()
    work["occurred_at"] = pd.to_datetime(work["occurred_at"], utc=True)
    for _, group in work.groupby("badge_id", sort=False):
        ordered = group.sort_values(["occurred_at", "event_id"])
        live: deque[tuple[pd.Timestamp, str, str]] = deque()
        open_grants: dict[str, int] = {}
        for row in ordered.itertuples(index=False):
            moment = row.occurred_at
            cutoff = moment - window
            while live and live[0][0] < cutoff:
                _, old_zone, old_result = live.popleft()
                if old_result == "granted":
                    open_grants[old_zone] = open_grants.get(old_zone, 0) - 1
            counts[int(row.event_id)] = float(open_grants.get(row.zone, 0))
            live.append((moment, row.zone, row.result))
            if row.result == "granted":
                open_grants[row.zone] = open_grants.get(row.zone, 0) + 1
    return pd.Series(counts, dtype=float)
