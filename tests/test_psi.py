"""PSI on known shares, empty bins, and tiny samples."""

import math

import pytest

from detector.services.drift import (
    DRIFT_THRESHOLD,
    SHARE_FLOOR,
    WARN_THRESHOLD,
    population_stability_index,
    status_for,
)


def _manual(expected: dict[str, float], actual: dict[str, float]) -> float:
    keys = sorted(set(expected) | set(actual))
    expected_total = sum(expected[key] for key in keys)
    actual_total = sum(actual[key] for key in keys)
    expected_share = []
    actual_share = []
    for key in keys:
        expected_share.append(max(expected[key] / expected_total, SHARE_FLOOR))
        actual_share.append(max(actual[key] / actual_total, SHARE_FLOOR))
    expected_norm = sum(expected_share)
    actual_norm = sum(actual_share)
    total = 0.0
    for left, right in zip(expected_share, actual_share, strict=True):
        left /= expected_norm
        right /= actual_norm
        total += (right - left) * math.log(right / left)
    return total


def test_identical_distribution_is_zero():
    counts = {"09": 40.0, "10": 60.0}
    assert population_stability_index(counts, counts) == pytest.approx(0.0, abs=1e-12)
    assert status_for(0.0) == "ok"


def test_known_shift_matches_the_share_formula():
    expected = {"day": 50.0, "night": 50.0}
    actual = {"day": 90.0, "night": 10.0}
    psi = population_stability_index(expected, actual)
    assert psi == pytest.approx(_manual(expected, actual), rel=1e-9)
    assert psi == pytest.approx(
        (0.9 - 0.5) * math.log(0.9 / 0.5) + (0.1 - 0.5) * math.log(0.1 / 0.5),
        rel=1e-9,
    )
    assert status_for(psi) == "drift"
    assert psi > DRIFT_THRESHOLD


def test_moderate_shift_is_warn():
    expected = {"day": 50.0, "night": 50.0}
    actual = {"day": 70.0, "night": 30.0}
    psi = population_stability_index(expected, actual)
    assert psi == pytest.approx(_manual(expected, actual), rel=1e-9)
    assert WARN_THRESHOLD <= psi < DRIFT_THRESHOLD
    assert status_for(psi) == "warn"


def test_status_thresholds_are_inclusive_on_the_upper_edge():
    assert status_for(0.099999) == "ok"
    assert status_for(WARN_THRESHOLD) == "warn"
    assert status_for(0.249999) == "warn"
    assert status_for(DRIFT_THRESHOLD) == "drift"


def test_empty_bins_stay_finite():
    expected = {"HC-N1": 100.0, "GA-LOBBY": 0.0}
    actual = {"HC-N1": 50.0, "GA-LOBBY": 50.0}
    psi = population_stability_index(expected, actual)
    assert math.isfinite(psi)
    assert psi == pytest.approx(_manual(expected, actual), rel=1e-9)
    assert psi > DRIFT_THRESHOLD

    both_empty = {"09": 10.0, "02": 0.0}
    assert population_stability_index(both_empty, {"09": 4.0, "02": 0.0}) == pytest.approx(0.0)


def test_small_samples_do_not_explode():
    assert population_stability_index({"only": 1.0}, {"only": 1.0}) == pytest.approx(0.0)
    shifted = population_stability_index({"left": 1.0}, {"right": 2.0})
    assert math.isfinite(shifted)
    assert shifted > 0
    assert population_stability_index({}, {"a": 1.0}) == 0.0
    assert population_stability_index({"a": 5.0}, {}) == 0.0
    assert population_stability_index({}, {}) == 0.0
    tiny = population_stability_index({"a": 1.0}, {"a": 1.0, "b": 1.0})
    assert math.isfinite(tiny)
