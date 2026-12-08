"""Patrol metrics, the 0-100 score, and the planted shift problems."""

from datetime import timedelta

from sqlalchemy import select

from detector.db import session_scope
from detector.domain import Swipe
from detector.models import Alert, PatrolShift
from detector.patrol_synthetic import (
    EXPECTED_ALERTS,
    build_patrol_plan,
    install_patrol_demo,
)
from detector.services.patrol import RouteView, analyze_shift
from detector.services.pipeline import sync_alerts
from detector.services.rules import detect_rules
from detector.site import make_local
from detector.synthetic import frame_to_swipes


def swipe(**overrides) -> Swipe:
    base = {
        "event_id": 1,
        "badge_id": "GRD-001",
        "person_type": "guard",
        "door_id": "HC-A1",
        "zone": "Atrium",
        "zone_sensitivity": "low",
        "occurred_at": make_local(2026, 1, 6, 8, 0),
        "result": "granted",
    }
    base.update(overrides)
    return Swipe(**base)


def _route(*door_ids: str, interval: int = 60, name: str = "Test") -> RouteView:
    return RouteView(door_ids=door_ids, expected_interval_minutes=interval, name=name)


def test_coverage_is_the_share_of_route_doors_opened():
    start = make_local(2026, 1, 6, 8, 0)
    analysis = analyze_shift(
        _route("HC-A1", "HC-N1"),
        start,
        start + timedelta(hours=1),
        [swipe(occurred_at=start)],
        badge_id="GRD-001",
    )
    assert analysis.coverage_pct == 50.0
    assert analysis.completed_rounds == 0
    assert analysis.missed_doors == ["HC-N1"]


def test_completed_rounds_and_average_duration():
    start = make_local(2026, 1, 6, 8, 0)
    first = [
        swipe(event_id=1, occurred_at=start),
        swipe(event_id=2, door_id="HC-A2", zone="Cafe", occurred_at=start + timedelta(minutes=10)),
    ]
    second = [
        swipe(event_id=3, occurred_at=start + timedelta(minutes=30)),
        swipe(
            event_id=4,
            door_id="HC-A2",
            zone="Cafe",
            occurred_at=start + timedelta(minutes=50),
        ),
    ]
    analysis = analyze_shift(
        _route("HC-A1", "HC-A2"),
        start,
        start + timedelta(hours=1),
        [*first, *second],
        badge_id="GRD-001",
    )
    assert analysis.completed_rounds == 2
    assert analysis.average_round_minutes == 15.0


def test_max_gap_includes_the_edges_of_the_shift():
    start = make_local(2026, 1, 6, 8, 0)
    end = start + timedelta(hours=4)
    analysis = analyze_shift(
        _route("HC-A1", "HC-N1", interval=60),
        start,
        end,
        [
            swipe(event_id=1, occurred_at=start),
            swipe(event_id=2, occurred_at=start + timedelta(hours=2)),
        ],
        badge_id="GRD-001",
    )
    assert analysis.max_gap_minutes == 120.0
    assert "120 minutes" in " ".join(analysis.findings)


def test_route_order_adherence_counts_forward_steps_only():
    start = make_local(2026, 1, 6, 8, 0)
    analysis = analyze_shift(
        _route("HC-A1", "HC-N1", "HC-W1"),
        start,
        start + timedelta(hours=2),
        [
            swipe(event_id=1, door_id="HC-A1", zone="Atrium", occurred_at=start),
            swipe(
                event_id=2,
                door_id="HC-N1",
                zone="Office North",
                occurred_at=start + timedelta(minutes=5),
            ),
            swipe(
                event_id=3,
                door_id="HC-A1",
                zone="Atrium",
                occurred_at=start + timedelta(minutes=10),
            ),
        ],
        badge_id="GRD-001",
    )
    assert analysis.route_order_adherence == 0.5


def test_sensitive_zone_coverage_ignores_routes_with_no_sensitive_door():
    start = make_local(2026, 1, 6, 8, 0)
    plain = analyze_shift(
        _route("HC-A1", "HC-A2"),
        start,
        start + timedelta(hours=1),
        [swipe(occurred_at=start)],
        badge_id="GRD-001",
    )
    assert plain.sensitive_zone_coverage_pct == 100.0
    sensitive = analyze_shift(
        _route("HC-A1", "HC-H1"),
        start,
        start + timedelta(hours=1),
        [swipe(occurred_at=start)],
        badge_id="GRD-001",
    )
    assert sensitive.sensitive_zone_coverage_pct == 0.0
    covered = analyze_shift(
        _route("HC-A1", "HC-H1"),
        start,
        start + timedelta(hours=1),
        [
            swipe(
                event_id=2,
                door_id="HC-H1",
                zone="Server Hall",
                zone_sensitivity="high",
                occurred_at=start + timedelta(minutes=5),
            )
        ],
        badge_id="GRD-001",
    )
    assert covered.sensitive_zone_coverage_pct == 100.0


def test_full_walk_scores_100_and_a_rushed_round_loses_25():
    start = make_local(2026, 1, 6, 8, 0)
    end = start + timedelta(hours=1)
    calm = [
        swipe(event_id=1, occurred_at=start),
        swipe(
            event_id=2,
            door_id="HC-A2",
            zone="Cafe",
            occurred_at=start + timedelta(minutes=10),
        ),
    ]
    rushed = [
        swipe(event_id=1, occurred_at=start),
        swipe(
            event_id=2,
            door_id="HC-A2",
            zone="Cafe",
            occurred_at=start + timedelta(seconds=1),
        ),
    ]
    calm_score = analyze_shift(
        _route("HC-A1", "HC-A2", interval=60), start, end, calm, badge_id="GRD-001", shift_id=1
    )
    rushed_score = analyze_shift(
        _route("HC-A1", "HC-A2", interval=60), start, end, rushed, badge_id="GRD-001", shift_id=2
    )
    assert calm_score.score == 100.0
    assert calm_score.hits == []
    assert rushed_score.score == 75.0
    assert rushed_score.hits[0].rules == ["rushed_round"]
    assert "seconds" in rushed_score.hits[0].reasons[0]


def test_shift_with_no_swipe_scores_zero():
    start = make_local(2026, 1, 6, 22, 0)
    end = make_local(2026, 1, 7, 6, 0)
    analysis = analyze_shift(
        _route("HC-A1", "HC-H1", interval=90, name="Perimeter"),
        start,
        end,
        [],
        badge_id="GRD-006",
        shift_id=9,
    )
    assert analysis.score == 0.0
    assert analysis.completed_rounds == 0
    assert analysis.coverage_pct == 0.0
    assert len(analysis.hits) == 1
    assert analysis.hits[0].rules == ["no_patrol_in_shift"]
    assert analysis.hits[0].event_ids == []
    assert "No granted swipe" in analysis.findings[0]
    assert "GRD-006" in analysis.hits[0].reasons[0]


def test_plan_is_stable_and_rules_ignore_guard_swipes():
    shifts, first = build_patrol_plan()
    _, second = build_patrol_plan()
    assert first.equals(second)
    assert len(shifts) == 8
    assert detect_rules(frame_to_swipes(first)) == []
    assert set(first["badge_id"]) == {f"GRD-{number:03d}" for number in range(1, 6)}


def test_planted_patrol_problems_match_the_expected_detectors(client):
    with session_scope() as session:
        assert install_patrol_demo(session)
        sync_alerts(session)
        shifts = list(session.scalars(select(PatrolShift)))
        alerts = list(session.scalars(select(Alert)))
    by_badge: dict[str, set[str]] = {}
    for alert in alerts:
        by_badge.setdefault(alert.badge_id, set()).update(alert.detectors or [])
    for badge_id, expected in EXPECTED_ALERTS.items():
        assert by_badge.get(badge_id, set()) == set(expected), badge_id
    scores = {shift.badge_id: [] for shift in shifts}
    for shift in shifts:
        scores[shift.badge_id].append(shift.score)
    assert scores["GRD-001"] == [100.0, 100.0, 100.0]
    assert scores["GRD-006"] == [0.0]
    gap = next(shift for shift in shifts if shift.badge_id == "GRD-003")
    assert gap.max_gap_minutes is not None
    assert gap.max_gap_minutes > 90 * 1.5
    rushed = [alert for alert in alerts if alert.badge_id == "GRD-004"]
    assert len(rushed) == 5
    assert all(alert.severity == "high" for alert in rushed)
