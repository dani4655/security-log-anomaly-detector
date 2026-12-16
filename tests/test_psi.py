"""Population Stability Index on known bins, empty bins, and small samples."""

import math

import pytest

from detector.services.psi import (
    BADGE_HOUR_BINS,
    EPSILON,
    MIN_SAMPLES,
    PSI_DRIFT_AT,
    PSI_WARN_AT,
    badge_hour_bin,
    is_reliable,
    population_stability_index,
    psi_from_binned_values,
    psi_from_labels,
    score_bin,
    status_for_psi,
)


def test_known_two_bin_distribution():
    # (0.1 - 0.5) * ln(0.1 / 0.5) + (0.9 - 0.5) * ln(0.9 / 0.5)
    assert population_stability_index([50, 50], [10, 90]) == pytest.approx(0.8788898309344877)
    mild = population_stability_index([50, 50], [30, 70])
    assert PSI_WARN_AT <= mild < PSI_DRIFT_AT
    assert status_for_psi(round(mild, 4)) == "warn"


def test_identical_bins_are_zero():
    assert population_stability_index([10, 20, 30], [10, 20, 30]) == pytest.approx(0.0, abs=1e-12)
    assert population_stability_index([0, 0], [0, 0]) == 0.0
    assert psi_from_labels([], []) == 0.0
    assert psi_from_labels(["HC-N1", "HC-S1"] * 20, ["HC-N1", "HC-S1"] * 15) == pytest.approx(
        0.0, abs=1e-12
    )


def test_empty_bins_stay_finite():
    assert EPSILON == 1e-6
    value = population_stability_index([10, 0, 10], [0, 10, 10])
    assert math.isfinite(value)
    assert value == pytest.approx(_floored_psi([10, 0, 10], [0, 10, 10]))
    assert value > 0
    assert population_stability_index([10, 0, 10], [30, 0, 10]) == pytest.approx(
        population_stability_index([10, 10], [30, 10])
    )


def test_small_samples_stay_finite():
    value = population_stability_index([2, 1, 0], [0, 1, 3])
    assert math.isfinite(value)
    assert value > 0
    labeled = psi_from_labels(["HC-N1", "HC-N1", "HC-S1"], ["HC-S1", "HC-S1", "HC-N1"])
    assert math.isfinite(labeled)
    assert is_reliable(3, 3) is False
    assert is_reliable(MIN_SAMPLES - 1, 10_000) is False
    assert is_reliable(MIN_SAMPLES, MIN_SAMPLES) is True


def test_new_category_drifts():
    value = psi_from_labels(["HC-N1"] * 90, ["HC-N1"] * 40 + ["GA-DATA_HALL"] * 50)
    assert math.isfinite(value)
    assert value >= PSI_DRIFT_AT
    assert status_for_psi(round(value, 4)) == "drift"


def test_badge_hour_and_score_bins():
    assert badge_hour_bin(1) == 1
    assert badge_hour_bin(4.2) == 4
    assert badge_hour_bin(5) == 5
    assert badge_hour_bin(20) == 5
    assert score_bin(0.0) == 0
    assert score_bin(0.2) == 1
    assert score_bin(0.799) == 3
    assert score_bin(1.0) == 4
    shifted = psi_from_binned_values(
        [1.0] * 100,
        [1.0] * 50 + [20.0] * 50,
        badge_hour_bin,
        BADGE_HOUR_BINS,
    )
    assert math.isfinite(shifted)
    assert shifted >= PSI_DRIFT_AT
    assert psi_from_binned_values([1.0] * 40, [1.0] * 40, badge_hour_bin, BADGE_HOUR_BINS) == (
        pytest.approx(0.0, abs=1e-12)
    )


def test_status_thresholds():
    assert PSI_WARN_AT == 0.1
    assert PSI_DRIFT_AT == 0.25
    assert status_for_psi(0.0) == "ok"
    assert status_for_psi(0.0999) == "ok"
    assert status_for_psi(0.1) == "warn"
    assert status_for_psi(0.2499) == "warn"
    assert status_for_psi(0.25) == "drift"
    assert status_for_psi(1.5) == "drift"


def test_mismatched_bins_raise():
    with pytest.raises(ValueError):
        population_stability_index([1, 2], [1])


def _floored_psi(expected: list[float], actual: list[float]) -> float:
    paired: list[tuple[float, float]] = []
    for left, right in zip(expected, actual, strict=True):
        if left == 0 and right == 0:
            continue
        paired.append((left if left > 0 else EPSILON, right if right > 0 else EPSILON))
    expected_total = sum(item[0] for item in paired)
    actual_total = sum(item[1] for item in paired)
    total = 0.0
    for left, right in paired:
        left_share = left / expected_total
        right_share = right / actual_total
        total += (right_share - left_share) * math.log(right_share / left_share)
    return max(0.0, total)
