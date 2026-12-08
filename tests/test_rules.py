"""Unit tests for each explainable rule."""

from datetime import timedelta

from detector.domain import Swipe
from detector.services.rules import detect_off_hours, detect_rules
from detector.site import make_local, to_local


def swipe(**overrides) -> Swipe:
    base = {
        "event_id": 1,
        "badge_id": "EMP-001",
        "person_type": "employee",
        "door_id": "HC-N1",
        "zone": "Office North",
        "zone_sensitivity": "low",
        "occurred_at": make_local(2026, 1, 6, 9, 0),
        "result": "granted",
    }
    base.update(overrides)
    return Swipe(**base)


def test_guard_night_entry_is_not_an_access_alert():
    guard = swipe(
        person_type="guard",
        badge_id="GRD-001",
        door_id="HC-C1",
        zone="Isolation Suite",
        zone_sensitivity="critical",
        occurred_at=make_local(2026, 1, 21, 2, 14),
    )
    employee = swipe(
        event_id=2,
        door_id="HC-C1",
        zone="Isolation Suite",
        zone_sensitivity="critical",
        occurred_at=make_local(2026, 1, 21, 2, 20),
    )
    hits = detect_rules([guard, employee])
    assert len(hits) == 1
    assert hits[0].badge_id == "EMP-001"
    assert detect_off_hours([guard]) == []


def test_off_hours_flags_night_grant_to_a_sensitive_zone():
    hits = detect_off_hours(
        [
            swipe(
                door_id="HC-C1",
                zone="Isolation Suite",
                zone_sensitivity="critical",
                occurred_at=make_local(2026, 1, 21, 2, 14),
            )
        ]
    )
    assert len(hits) == 1
    assert hits[0].severity == "critical"
    assert hits[0].rules == ["off_hours_sensitive"]
    assert "outside staffed hours" in hits[0].reasons[0]
    assert "02:14" in hits[0].reasons[0]


def test_off_hours_ignores_staffed_hours_denials_and_low_zones():
    night = make_local(2026, 1, 21, 2, 14)
    assert (
        detect_off_hours(
            [
                swipe(
                    door_id="HC-C1",
                    zone="Isolation Suite",
                    zone_sensitivity="critical",
                    occurred_at=make_local(2026, 1, 21, 10, 0),
                )
            ]
        )
        == []
    )
    assert (
        detect_off_hours(
            [swipe(door_id="HC-A1", zone="Atrium", zone_sensitivity="low", occurred_at=night)]
        )
        == []
    )
    assert (
        detect_off_hours(
            [
                swipe(
                    door_id="HC-C1",
                    zone="Isolation Suite",
                    zone_sensitivity="critical",
                    occurred_at=night,
                    result="denied",
                )
            ]
        )
        == []
    )


def test_off_hours_boundary_is_six_and_twenty():
    sensitive = {"door_id": "HC-H1", "zone": "Server Hall", "zone_sensitivity": "high"}
    assert detect_off_hours([swipe(occurred_at=make_local(2026, 1, 21, 6, 0), **sensitive)]) == []
    assert detect_off_hours([swipe(occurred_at=make_local(2026, 1, 21, 19, 59), **sensitive)]) == []
    assert (
        len(detect_off_hours([swipe(occurred_at=make_local(2026, 1, 21, 5, 59), **sensitive)])) == 1
    )
    assert (
        len(detect_off_hours([swipe(occurred_at=make_local(2026, 1, 21, 20, 0), **sensitive)])) == 1
    )


def test_weekend_daytime_is_not_off_hours():
    when = make_local(2026, 1, 17, 10, 30)
    assert to_local(when).weekday() == 5
    hits = detect_off_hours(
        [swipe(occurred_at=when, door_id="HC-H1", zone="Server Hall", zone_sensitivity="high")]
    )
    assert hits == []


def test_impossible_travel_and_not_a_normal_walk():
    start = make_local(2026, 1, 21, 10, 0)
    far = [
        swipe(
            event_id=1, door_id="HC-A1", zone="Atrium", zone_sensitivity="low", occurred_at=start
        ),
        swipe(
            event_id=2,
            door_id="HC-C1",
            zone="Isolation Suite",
            zone_sensitivity="critical",
            occurred_at=start + timedelta(seconds=75),
        ),
    ]
    hits = detect_rules(far)
    assert len(hits) == 1
    assert hits[0].rules == ["impossible_travel"]
    assert "m/s" in hits[0].reasons[0]
    assert (
        detect_rules(
            [
                far[0],
                swipe(
                    event_id=2,
                    door_id="HC-C1",
                    zone="Isolation Suite",
                    zone_sensitivity="critical",
                    occurred_at=start + timedelta(minutes=10),
                ),
            ]
        )
        == []
    )


def test_nearby_doors_alert_only_when_the_walk_is_impossible():
    start = make_local(2026, 1, 21, 10, 0)
    pair = lambda seconds: [  # noqa: E731
        swipe(
            event_id=1, door_id="HC-A1", zone="Atrium", zone_sensitivity="low", occurred_at=start
        ),
        swipe(
            event_id=2,
            door_id="HC-A2",
            zone="Cafe",
            zone_sensitivity="low",
            occurred_at=start + timedelta(seconds=seconds),
        ),
    ]
    fast = detect_rules(pair(5))
    assert len(fast) == 1
    assert "concurrent_use" in fast[0].rules
    assert "cannot be at both" in fast[0].reasons[0]
    assert detect_rules(pair(30)) == []


def test_same_door_twice_quickly_is_not_sharing():
    start = make_local(2026, 1, 21, 10, 0)
    hits = detect_rules(
        [
            swipe(event_id=1, occurred_at=start),
            swipe(event_id=2, occurred_at=start + timedelta(seconds=5)),
        ]
    )
    assert hits == []


def test_denial_burst_threshold():
    start = make_local(2026, 1, 20, 23, 5)

    def denied(count: int, gap_seconds: int) -> list[Swipe]:
        return [
            swipe(
                event_id=index + 1,
                door_id="HC-H2",
                zone="Records Cage",
                zone_sensitivity="high",
                result="denied",
                occurred_at=start + timedelta(seconds=gap_seconds * index),
            )
            for index in range(count)
        ]

    hits = detect_rules(denied(5, 60))
    assert len(hits) == 1
    assert hits[0].rules == ["denial_burst"]
    assert "5 denied" in hits[0].reasons[0]
    assert detect_rules(denied(4, 30)) == []
    assert detect_rules(denied(5, 240)) == []


def test_first_time_sensitive_zone_needs_history():
    def history(count: int) -> list[Swipe]:
        return [
            swipe(event_id=index + 1, occurred_at=make_local(2026, 1, 6, 9, index))
            for index in range(count)
        ]

    new_zone = swipe(
        event_id=99,
        door_id="HC-C1",
        zone="Isolation Suite",
        zone_sensitivity="critical",
        occurred_at=make_local(2026, 1, 8, 11, 0),
    )
    ready = detect_rules([*history(8), new_zone])
    assert any("first_time_sensitive_zone" in hit.rules for hit in ready)
    assert all(
        "first_time_sensitive_zone" not in hit.rules
        for hit in detect_rules([*history(7), new_zone])
    )
    repeat = swipe(
        event_id=100,
        door_id="HC-C1",
        zone="Isolation Suite",
        zone_sensitivity="critical",
        occurred_at=make_local(2026, 1, 8, 15, 0),
    )
    repeat_hits = detect_rules([*history(8), new_zone, repeat])
    first_time_ids = [
        event_id
        for hit in repeat_hits
        for event_id in hit.event_ids
        if "first_time_sensitive_zone" in hit.rules
    ]
    assert 99 in first_time_ids
    assert 100 not in first_time_ids


def test_denied_attempt_does_not_count_as_a_prior_grant():
    prior = [
        swipe(event_id=index + 1, occurred_at=make_local(2026, 1, 6, 9, index))
        for index in range(8)
    ]
    denied = swipe(
        event_id=9,
        door_id="HC-H2",
        zone="Records Cage",
        zone_sensitivity="high",
        result="denied",
        occurred_at=make_local(2026, 1, 7, 11, 0),
    )
    granted = swipe(
        event_id=10,
        door_id="HC-H2",
        zone="Records Cage",
        zone_sensitivity="high",
        occurred_at=make_local(2026, 1, 7, 12, 0),
    )
    hits = detect_rules([*prior, denied, granted])
    assert any(hit.event_ids == [10] and "first_time_sensitive_zone" in hit.rules for hit in hits)


def test_low_zone_first_visit_is_not_flagged():
    prior = [
        swipe(event_id=index + 1, occurred_at=make_local(2026, 1, 6, 9, index))
        for index in range(8)
    ]
    cafe = swipe(
        event_id=9,
        door_id="HC-A2",
        zone="Cafe",
        zone_sensitivity="low",
        occurred_at=make_local(2026, 1, 6, 12, 0),
    )
    assert detect_rules([*prior, cafe]) == []


def test_off_hours_and_first_visit_merge_into_one_alert():
    prior = [
        swipe(event_id=index + 1, occurred_at=make_local(2026, 1, 6, 9, index))
        for index in range(8)
    ]
    night = swipe(
        event_id=20,
        door_id="HC-C1",
        zone="Isolation Suite",
        zone_sensitivity="critical",
        occurred_at=make_local(2026, 1, 21, 2, 14),
    )
    hits = detect_rules([*prior, night])
    assert len(hits) == 1
    assert "off_hours_sensitive" in hits[0].rules
    assert "first_time_sensitive_zone" in hits[0].rules
    assert len(hits[0].reasons) == 2
    assert hits[0].severity == "critical"
