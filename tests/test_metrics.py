from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from detector.services.metrics import holdout_start_for, metrics_for_window, prf


@dataclass
class Row:
    id: int
    occurred_at: datetime
    planted_anomaly: bool


def test_precision_recall_f1():
    precision, recall, f1 = prf(8, 2, 2)
    assert precision == 0.8
    assert recall == 0.8
    assert f1 == 0.8


def test_zero_division_is_zero():
    assert prf(0, 0, 0) == (0.0, 0.0, 0.0)


def test_time_split_boundary_and_rates():
    latest = datetime(2026, 1, 24, tzinfo=UTC)
    earlier = latest - timedelta(days=10)
    cutoff = holdout_start_for([earlier, latest])
    assert cutoff == latest - timedelta(days=7)

    events = [
        Row(1, cutoff - timedelta(hours=2), True),
        Row(2, cutoff - timedelta(hours=1), True),
        Row(3, cutoff - timedelta(days=1), False),
        Row(4, cutoff - timedelta(days=2), False),
        Row(5, cutoff, True),
        Row(6, latest, False),
    ]
    flagged = {1, 3, 5}
    in_sample = metrics_for_window(events, flagged, start=None, end=cutoff)
    holdout = metrics_for_window(events, flagged, start=cutoff, end=None)

    assert in_sample["true_positives"] == 1
    assert in_sample["false_positives"] == 1
    assert in_sample["false_negatives"] == 1
    assert in_sample["precision"] == 0.5
    assert in_sample["recall"] == 0.5
    assert in_sample["f1"] == 0.5
    assert in_sample["false_positive_rate"] == 0.5
    assert holdout["true_positives"] == 1
    assert holdout["false_positives"] == 0
    assert holdout["false_negatives"] == 0
    assert holdout["precision"] == 1.0
    assert holdout["recall"] == 1.0
    assert holdout["f1"] == 1.0
    assert holdout["false_positive_rate"] == 0.0
    assert in_sample["planted_events"] + holdout["planted_events"] == 3


def test_empty_window_rates_are_zero():
    cutoff = datetime(2026, 1, 10, tzinfo=UTC)
    window = metrics_for_window(
        [Row(1, cutoff, False)],
        set(),
        start=None,
        end=cutoff,
    )
    assert window["precision"] == 0.0
    assert window["recall"] == 0.0
    assert window["f1"] == 0.0
    assert window["planted_events"] == 0
    assert window["false_positive_rate"] == 0.0
