"""Population Stability Index for the drift check.

PSI compares a reference distribution with a recent one. Values below 0.1 are
treated as stable, values from 0.1 up to but not including 0.25 as a warning,
and values of 0.25 or more as drift. A bin that is empty on one side is
floored to ``EPSILON`` before the shares are normalized, so the logarithm
stays finite. Bins that are empty on both sides are left out.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable, Sequence

EPSILON = 1e-6
PSI_WARN_AT = 0.1
PSI_DRIFT_AT = 0.25
MIN_SAMPLES = 30

DRIFT_FEATURES = (
    "hour_of_day",
    "door_frequency",
    "zone_frequency",
    "events_per_badge_per_hour",
    "anomaly_score",
)

FEATURE_DESCRIPTIONS = {
    "hour_of_day": "Share of occupant events in each site-local hour.",
    "door_frequency": "Share of occupant events at each door.",
    "zone_frequency": "Share of occupant events in each zone.",
    "events_per_badge_per_hour": (
        "Events for the same badge in the same local hour, weighted per event "
        "and binned as 1, 2, 3, 4, and 5 or more."
    ),
    "anomaly_score": (
        "IsolationForest score in bins [0, 0.2), [0.2, 0.4), [0.4, 0.6), [0.6, 0.8), and [0.8, 1]."
    ),
}

# Last bin is "5 or more".
BADGE_HOUR_BINS = (1, 2, 3, 4, 5)
SCORE_BINS = (0, 1, 2, 3, 4)


def status_for_psi(psi: float) -> str:
    """Map a PSI value to ok, warn, or drift."""

    if psi >= PSI_DRIFT_AT:
        return "drift"
    if psi >= PSI_WARN_AT:
        return "warn"
    return "ok"


def is_reliable(reference_samples: int, recent_samples: int) -> bool:
    """True when both windows are large enough for the alert rule."""

    return reference_samples >= MIN_SAMPLES and recent_samples >= MIN_SAMPLES


def population_stability_index(
    expected_counts: Sequence[float],
    actual_counts: Sequence[float],
) -> float:
    """PSI from aligned bin counts.

    ``expected_counts`` is the reference window. ``actual_counts`` is the
    recent window. The two sequences must be the same length.
    """

    if len(expected_counts) != len(actual_counts):
        raise ValueError("bin counts must align")
    paired: list[tuple[float, float]] = []
    for expected, actual in zip(expected_counts, actual_counts, strict=True):
        if expected == 0 and actual == 0:
            continue
        paired.append(
            (
                float(expected) if expected > 0 else EPSILON,
                float(actual) if actual > 0 else EPSILON,
            )
        )
    if not paired:
        return 0.0
    expected_total = sum(item[0] for item in paired)
    actual_total = sum(item[1] for item in paired)
    psi = 0.0
    for expected, actual in paired:
        expected_share = expected / expected_total
        actual_share = actual / actual_total
        psi += (actual_share - expected_share) * math.log(actual_share / expected_share)
    return max(0.0, psi)


def psi_from_labels(reference: Sequence[object], recent: Sequence[object]) -> float:
    """PSI over the categories that appear in either sequence."""

    keys = sorted(set(reference) | set(recent), key=str)
    if not keys:
        return 0.0
    reference_counts = Counter(reference)
    recent_counts = Counter(recent)
    return population_stability_index(
        [float(reference_counts[key]) for key in keys],
        [float(recent_counts[key]) for key in keys],
    )


def psi_from_binned_values(
    reference: Sequence[float],
    recent: Sequence[float],
    bin_of: Callable[[float], int],
    bins: Sequence[int],
) -> float:
    """PSI using a fixed bin list. Empty bins stay in the alignment."""

    reference_counts = Counter(bin_of(value) for value in reference)
    recent_counts = Counter(bin_of(value) for value in recent)
    return population_stability_index(
        [float(reference_counts[item]) for item in bins],
        [float(recent_counts[item]) for item in bins],
    )


def badge_hour_bin(value: float) -> int:
    """Map an event-count to bins 1, 2, 3, 4, or 5 (five or more)."""

    if value >= 5:
        return 5
    if value < 1:
        return 1
    return int(value)


def score_bin(value: float) -> int:
    """Map a score in [0, 1] onto five equal-width bins. 1.0 is in the last."""

    if value >= 1:
        return 4
    if value < 0:
        return 0
    return min(4, int(value / 0.2))
