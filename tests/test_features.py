"""Unit tests for the per-swipe feature builder."""

from datetime import timedelta

import pandas as pd

from detector.services.features import (
    FEATURE_COLUMNS,
    build_features,
    prior_zone_grants_within,
)
from detector.site import distance_m, make_local


def _frame(rows: list[dict]) -> pd.DataFrame:
    return pd.DataFrame(rows)


def test_feature_columns_are_stable():
    assert FEATURE_COLUMNS == [
        "hour",
        "weekday",
        "zone_sensitivity",
        "denial_rate",
        "distinct_doors_per_hour",
        "travel_speed_mps",
        "prior_granted_visits_to_zone",
    ]


def test_feature_values_for_a_short_badge_history():
    rows = [
        {
            "event_id": 1,
            "badge_id": "EMP-001",
            "door_id": "HC-A1",
            "zone": "Atrium",
            "zone_sensitivity": "low",
            "occurred_at": make_local(2026, 1, 6, 9, 0),
            "result": "granted",
        },
        {
            "event_id": 2,
            "badge_id": "EMP-001",
            "door_id": "HC-A1",
            "zone": "Atrium",
            "zone_sensitivity": "low",
            "occurred_at": make_local(2026, 1, 6, 9, 10),
            "result": "denied",
        },
        {
            "event_id": 3,
            "badge_id": "EMP-001",
            "door_id": "HC-A2",
            "zone": "Cafe",
            "zone_sensitivity": "low",
            "occurred_at": make_local(2026, 1, 6, 9, 20),
            "result": "granted",
        },
        {
            "event_id": 4,
            "badge_id": "EMP-002",
            "door_id": "HC-N1",
            "zone": "Office North",
            "zone_sensitivity": "low",
            "occurred_at": make_local(2026, 1, 6, 9, 5),
            "result": "granted",
        },
    ]
    features = build_features(_frame(rows))
    assert list(features.index) == [1, 2, 3, 4]
    first = features.loc[1]
    assert first["hour"] == 9
    assert first["weekday"] == 1
    assert first["zone_sensitivity"] == 0
    assert first["denial_rate"] == 0
    assert first["trailing_denials"] == 0
    assert first["distinct_doors_per_hour"] == 2
    assert first["prior_granted_visits_to_zone"] == 0
    assert first["travel_speed_mps"] == 0

    second = features.loc[2]
    # One denial is below the burst threshold, so the rate is capped.
    assert second["denial_rate"] == 0.2
    assert second["trailing_denials"] == 1
    assert second["prior_granted_visits_to_zone"] == 1
    assert second["travel_speed_mps"] == 0

    third = features.loc[3]
    assert third["denial_rate"] == 0.2
    assert third["prior_granted_visits_to_zone"] == 0
    expected_speed = distance_m("HC-A1", "HC-A2") / 600
    assert abs(third["travel_speed_mps"] - expected_speed) < 1e-9

    other_badge = features.loc[4]
    assert other_badge["distinct_doors_per_hour"] == 1
    assert other_badge["denial_rate"] == 0


def test_critical_zone_encodes_as_three():
    features = build_features(
        _frame(
            [
                {
                    "event_id": 7,
                    "badge_id": "EMP-001",
                    "door_id": "HC-C1",
                    "zone": "Isolation Suite",
                    "zone_sensitivity": "critical",
                    "occurred_at": make_local(2026, 1, 6, 11, 0),
                    "result": "granted",
                }
            ]
        )
    )
    assert features.loc[7, "zone_sensitivity"] == 3


def test_empty_frame_has_the_expected_columns():
    features = build_features(
        pd.DataFrame(
            columns=[
                "event_id",
                "badge_id",
                "door_id",
                "zone",
                "zone_sensitivity",
                "occurred_at",
                "result",
            ]
        )
    )
    assert list(features.columns) == [*FEATURE_COLUMNS, "trailing_denials"]
    assert features.empty


def test_prior_zone_grants_within_drops_grants_older_than_the_window():
    now = make_local(2026, 1, 20, 9, 0)

    def row(event_id: int, when, zone: str, result: str, badge_id: str = "EMP-001") -> dict:
        return {
            "event_id": event_id,
            "badge_id": badge_id,
            "door_id": "HC-A1",
            "zone": zone,
            "zone_sensitivity": "low",
            "occurred_at": when,
            "result": result,
        }

    counts = prior_zone_grants_within(
        _frame(
            [
                row(1, now - timedelta(days=8), "Atrium", "granted"),
                row(2, now - timedelta(days=7), "Atrium", "granted"),
                row(3, now - timedelta(days=1), "Cafe", "granted"),
                row(4, now, "Atrium", "granted"),
                row(5, now + timedelta(minutes=1), "Atrium", "denied"),
                row(6, now + timedelta(minutes=2), "Atrium", "granted"),
                row(7, now, "Atrium", "granted", badge_id="EMP-002"),
            ]
        ),
        pd.Timedelta(days=7),
    )
    assert counts.loc[1] == 0
    assert counts.loc[2] == 1
    assert counts.loc[3] == 0
    # The grant 8 days earlier is outside. The grant exactly 7 days earlier counts.
    assert counts.loc[4] == 1
    # One minute later the 7-day-old grant falls out. The denial does not add.
    assert counts.loc[5] == 1
    assert counts.loc[6] == 1
    assert counts.loc[7] == 0
    assert prior_zone_grants_within(_frame([]), pd.Timedelta(days=7)).empty
