"""Deterministic Glassmere badge log with planted, labeled anomalies.

Normal swipes stay inside staffed hours, on doors that badge already uses,
with enough time to walk. Anomalies are appended on a fixed schedule and
marked with `planted_anomaly` plus an `anomaly_type`. Those two columns are
evaluation labels. They are not features.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import date, timedelta

import pandas as pd

from detector.domain import Swipe
from detector.site import DOORS, as_utc, make_local

SEED = 42

COLUMNS = [
    "badge_id",
    "person_type",
    "door_id",
    "zone",
    "zone_sensitivity",
    "occurred_at",
    "result",
    "planted_anomaly",
    "anomaly_type",
]

EXPECTED_COUNTS = {
    "off_hours": 12,
    "impossible_travel": 20,
    "concurrent_use": 20,
    "denial_burst": 48,
    "first_time_zone": 8,
    "odd_hour": 6,
    "weekend_access": 4,
}


@dataclass(frozen=True)
class BadgePlan:
    badge_id: str
    person_type: str
    kind: str
    home_door: str
    midday_door: str
    extra_door: str | None = None


def generate_events(seed: int = SEED) -> pd.DataFrame:
    """Build the synthetic log. The same seed always yields the same rows."""

    rng = random.Random(seed)
    opening = date(2026, 1, 5)
    if opening.weekday() != 0:
        raise RuntimeError("Glassmere calendar must open on Monday 2026-01-05")
    days = [opening + timedelta(days=offset) for offset in range(19)]
    weekdays = [day for day in days if day.weekday() < 5]
    plans = _plans()
    rows: list[dict] = []

    for day in weekdays:
        for plan in plans:
            if plan.kind == "visitor":
                if day > weekdays[3]:
                    continue
                _add(
                    rows,
                    plan,
                    _stamp(day, _minute(rng, 9, 0, 9, 40), rng.randint(0, 59)),
                    "HC-A1",
                    "granted",
                )
                _add(
                    rows,
                    plan,
                    _stamp(day, _minute(rng, 11, 0, 11, 25), rng.randint(0, 59)),
                    "HC-N1",
                    "granted",
                )
                _add(
                    rows,
                    plan,
                    _stamp(day, _minute(rng, 15, 45, 16, 20), rng.randint(0, 59)),
                    "HC-A1",
                    "granted",
                )
                continue

            arrival_minute = _minute(rng, 7, 35, 8, 45)
            arrival_second = rng.randint(0, 59)
            arrival = _stamp(day, arrival_minute, arrival_second)
            if rng.random() < 0.08:
                _add(rows, plan, arrival - timedelta(seconds=40), plan.home_door, "denied")
            _add(rows, plan, arrival, plan.home_door, "granted")
            _add_midday(rows, rng, plan, day)
            departure_door = "HC-A1" if plan.kind == "facilities" else plan.home_door
            _add(
                rows,
                plan,
                _stamp(day, _minute(rng, 16, 50, 18, 10), rng.randint(0, 59)),
                departure_door,
                "granted",
            )

    _plant(rows, plans)
    _benign(rows, plans)
    frame = pd.DataFrame(rows, columns=COLUMNS)
    frame["occurred_at"] = pd.to_datetime(frame["occurred_at"], utc=True)
    frame["planted_anomaly"] = frame["planted_anomaly"].astype(bool)
    frame = frame.sort_values(
        ["occurred_at", "badge_id", "door_id"],
        kind="mergesort",
    ).reset_index(drop=True)
    _check_counts(frame)
    return frame


def summarize(frame: pd.DataFrame) -> str:
    planted = frame[frame["planted_anomaly"]]
    counts = planted["anomaly_type"].value_counts().to_dict()
    lines = [f"events={len(frame)} planted={len(planted)} badges={frame['badge_id'].nunique()}"]
    for name in sorted(counts):
        lines.append(f"  {name}: {counts[name]}")
    return "\n".join(lines)


def frame_to_swipes(frame: pd.DataFrame) -> list[Swipe]:
    """Assign event ids 1..n in frame order, matching a fresh database insert."""

    swipes: list[Swipe] = []
    for position, row in enumerate(frame.itertuples(index=False), start=1):
        occurred = (
            row.occurred_at.to_pydatetime()
            if isinstance(row.occurred_at, pd.Timestamp)
            else row.occurred_at
        )
        swipes.append(
            Swipe(
                event_id=position,
                badge_id=row.badge_id,
                person_type=row.person_type,
                door_id=row.door_id,
                zone=row.zone,
                zone_sensitivity=row.zone_sensitivity,
                occurred_at=as_utc(occurred),
                result=row.result,
            )
        )
    return swipes


def _plans() -> list[BadgePlan]:
    plans: list[BadgePlan] = []
    for number in range(1, 21):
        home = "HC-N1" if number % 2 else "HC-S1"
        plans.append(BadgePlan(f"EMP-{number:03d}", "employee", "office", home, "HC-A2", "HC-A1"))
    for number in range(21, 29):
        if number % 2:
            home, other = "HC-L2", "HC-L3"
        else:
            home, other = "HC-L3", "HC-L2"
        plans.append(BadgePlan(f"EMP-{number:03d}", "employee", "lab", home, other, "HC-W1"))
    for number in range(29, 33):
        plans.append(
            BadgePlan(f"EMP-{number:03d}", "employee", "facilities", "HC-H1", "HC-H2", "HC-A1")
        )
    for number in range(1, 9):
        plans.append(
            BadgePlan(f"CON-{number:03d}", "contractor", "contractor", "HC-W1", "HC-L2", "HC-A1")
        )
    for number in range(1, 7):
        plans.append(BadgePlan(f"VIS-{number:03d}", "visitor", "visitor", "HC-A1", "HC-N1"))
    return plans


def _add_midday(rows: list[dict], rng: random.Random, plan: BadgePlan, day: date) -> None:
    if plan.kind == "office":
        if rng.random() < 0.25:
            _add(
                rows,
                plan,
                _stamp(day, _minute(rng, 9, 15, 9, 45), rng.randint(0, 59)),
                "HC-A1",
                "granted",
            )
        if rng.random() < 0.65:
            _add(
                rows,
                plan,
                _stamp(day, _minute(rng, 12, 5, 13, 0), rng.randint(0, 59)),
                "HC-A2",
                "granted",
            )
        return
    if plan.kind == "lab":
        _add(
            rows,
            plan,
            _stamp(day, _minute(rng, 9, 20, 9, 50), rng.randint(0, 59)),
            plan.midday_door,
            "granted",
        )
        if day.weekday() == 0:
            _add(
                rows,
                plan,
                _stamp(day, _minute(rng, 12, 15, 12, 50), rng.randint(0, 59)),
                plan.extra_door or "HC-W1",
                "granted",
            )
        elif rng.random() < 0.7:
            _add(
                rows,
                plan,
                _stamp(day, _minute(rng, 12, 10, 13, 0), rng.randint(0, 59)),
                "HC-A2",
                "granted",
            )
        return
    if plan.kind == "facilities":
        _add(
            rows,
            plan,
            _stamp(day, _minute(rng, 9, 20, 9, 50), rng.randint(0, 59)),
            plan.midday_door,
            "granted",
        )
        return
    if plan.kind == "contractor":
        _add(
            rows,
            plan,
            _stamp(day, _minute(rng, 9, 20, 9, 50), rng.randint(0, 59)),
            plan.midday_door,
            "granted",
        )
        if rng.random() < 0.4:
            _add(
                rows,
                plan,
                _stamp(day, _minute(rng, 12, 10, 12, 50), rng.randint(0, 59)),
                "HC-A1",
                "granted",
            )


def _plant(rows: list[dict], plans: list[BadgePlan]) -> None:
    """Plant labeled anomalies in both halves of the log.

    The holdout is the last seven days. Dates before 16 January sit in the
    training window. Dates from 17 January sit in the holdout. The same seed
    still builds the same rows; only the calendar of the planted events is fixed.
    """

    by_id = {plan.badge_id: plan for plan in plans}

    facilities_nights = [
        ("EMP-029", 2026, 1, 6, 2, 10, "HC-H1"),
        ("EMP-030", 2026, 1, 7, 2, 22, "HC-H1"),
        ("EMP-031", 2026, 1, 8, 2, 40, "HC-H2"),
        ("EMP-032", 2026, 1, 9, 3, 12, "HC-H2"),
        ("EMP-002", 2026, 1, 13, 2, 36, "HC-C1"),
        ("EMP-003", 2026, 1, 14, 3, 2, "HC-C1"),
        ("EMP-031", 2026, 1, 20, 2, 40, "HC-H2"),
        ("EMP-032", 2026, 1, 20, 3, 12, "HC-H2"),
        ("EMP-001", 2026, 1, 21, 2, 14, "HC-C1"),
        ("EMP-004", 2026, 1, 21, 1, 47, "HC-C1"),
        ("EMP-029", 2026, 1, 22, 3, 5, "HC-H1"),
        ("EMP-030", 2026, 1, 22, 3, 18, "HC-H1"),
    ]
    for badge_id, year, month, day, hour, minute, door_id in facilities_nights:
        _add(
            rows,
            by_id[badge_id],
            make_local(year, month, day, hour, minute),
            door_id,
            "granted",
            planted=True,
            anomaly_type="off_hours",
        )

    travel_early = [f"EMP-{number:03d}" for number in range(5, 10)]
    travel_late = [f"EMP-{number:03d}" for number in range(10, 13)] + ["CON-001", "CON-002"]
    _plant_travel(rows, by_id, travel_early, 2026, 1, 7)
    _plant_travel(rows, by_id, travel_late, 2026, 1, 21)

    share_early = [f"EMP-{number:03d}" for number in range(13, 18)]
    share_late = [f"EMP-{number:03d}" for number in range(18, 23)]
    _plant_concurrent(rows, by_id, share_early, 2026, 1, 8)
    _plant_concurrent(rows, by_id, share_late, 2026, 1, 22)

    burst_early = [f"EMP-{number:03d}" for number in range(23, 27)]
    burst_late = ["EMP-027", "EMP-028", "CON-003", "CON-004"]
    _plant_burst(rows, by_id, burst_early, 2026, 1, 8)
    _plant_burst(rows, by_id, burst_late, 2026, 1, 20)

    for index, number in enumerate(range(13, 17)):
        _add(
            rows,
            by_id[f"EMP-{number:03d}"],
            make_local(2026, 1, 12, 11, 10, index),
            "HC-C1",
            "granted",
            planted=True,
            anomaly_type="first_time_zone",
        )
    for index, number in enumerate(range(17, 21)):
        _add(
            rows,
            by_id[f"EMP-{number:03d}"],
            make_local(2026, 1, 20, 11, 10, index),
            "HC-C1",
            "granted",
            planted=True,
            anomaly_type="first_time_zone",
        )

    for index, badge_id in enumerate(["CON-005", "CON-006", "CON-007"]):
        _add(
            rows,
            by_id[badge_id],
            make_local(2026, 1, 9, 19, 40, index),
            "HC-W1",
            "granted",
            planted=True,
            anomaly_type="odd_hour",
        )
    for index, badge_id in enumerate(["CON-008", "EMP-021", "EMP-022"]):
        _add(
            rows,
            by_id[badge_id],
            make_local(2026, 1, 21, 19, 40, index),
            "HC-W1",
            "granted",
            planted=True,
            anomaly_type="odd_hour",
        )

    for index, number in enumerate((1, 2)):
        plan = by_id[f"EMP-{number:03d}"]
        _add(
            rows,
            plan,
            make_local(2026, 1, 10, 10, 30, index),
            plan.home_door,
            "granted",
            planted=True,
            anomaly_type="weekend_access",
        )
    for index, number in enumerate((3, 4)):
        plan = by_id[f"EMP-{number:03d}"]
        _add(
            rows,
            plan,
            make_local(2026, 1, 17, 10, 30, index),
            plan.home_door,
            "granted",
            planted=True,
            anomaly_type="weekend_access",
        )


def _plant_travel(
    rows: list[dict],
    by_id: dict[str, BadgePlan],
    badges: list[str],
    year: int,
    month: int,
    day: int,
) -> None:
    for index, badge_id in enumerate(badges):
        start = make_local(year, month, day, 10, 10, index)
        _add(
            rows,
            by_id[badge_id],
            start,
            "HC-A1",
            "granted",
            planted=True,
            anomaly_type="impossible_travel",
        )
        _add(
            rows,
            by_id[badge_id],
            start + timedelta(seconds=75),
            "HC-C1",
            "granted",
            planted=True,
            anomaly_type="impossible_travel",
        )


def _plant_concurrent(
    rows: list[dict],
    by_id: dict[str, BadgePlan],
    badges: list[str],
    year: int,
    month: int,
    day: int,
) -> None:
    for index, badge_id in enumerate(badges):
        start = make_local(year, month, day, 15, 10, index)
        _add(
            rows,
            by_id[badge_id],
            start,
            "HC-N1",
            "granted",
            planted=True,
            anomaly_type="concurrent_use",
        )
        _add(
            rows,
            by_id[badge_id],
            start + timedelta(seconds=8),
            "HC-H1",
            "granted",
            planted=True,
            anomaly_type="concurrent_use",
        )


def _plant_burst(
    rows: list[dict],
    by_id: dict[str, BadgePlan],
    badges: list[str],
    year: int,
    month: int,
    day: int,
) -> None:
    for index, badge_id in enumerate(badges):
        start = make_local(year, month, day, 23, 5, 0) + timedelta(minutes=index)
        for step in range(6):
            _add(
                rows,
                by_id[badge_id],
                start + timedelta(seconds=70 * step),
                "HC-H2",
                "denied",
                planted=True,
                anomaly_type="denial_burst",
            )


def _benign(rows: list[dict], plans: list[BadgePlan]) -> None:
    """Recurring unusual swipes that are not attacks.

    `MNT-001` is a night maintenance crew: workshop at 01:40, then the cafe at
    01:55. Both doors sit below the off-hours rule, and the walk is ordinary.
    `EMP-040` keeps an early shift at 05:15 on an ordinary office door, then a
    normal daytime round. Neither pattern is planted. Labels stay off these rows.
    """

    del plans
    opening = date(2026, 1, 5)
    days = [opening + timedelta(days=offset) for offset in range(19)]
    early = BadgePlan("EMP-040", "employee", "office", "HC-N1", "HC-A2", "HC-A1")
    for day in days:
        if day.weekday() >= 5:
            continue
        _add(rows, early, make_local(day.year, day.month, day.day, 5, 15), "HC-N1", "granted")
        _add(rows, early, make_local(day.year, day.month, day.day, 8, 10), "HC-N1", "granted")
        _add(rows, early, make_local(day.year, day.month, day.day, 12, 30), "HC-A2", "granted")
        _add(rows, early, make_local(day.year, day.month, day.day, 17, 10), "HC-N1", "granted")

    # Two doors in the same hour. Both are below the off-hours rule (workshop
    # is medium, cafe is low) and the walk between them is ordinary. The
    # forest still treats the pair as unusual.
    crew = BadgePlan("MNT-001", "contractor", "contractor", "HC-W1", "HC-A2")
    for day in days:
        if day.weekday() >= 5:
            continue
        _add(rows, crew, make_local(day.year, day.month, day.day, 1, 40), "HC-W1", "granted")
        _add(rows, crew, make_local(day.year, day.month, day.day, 1, 55), "HC-A2", "granted")


def _add(
    rows: list[dict],
    plan: BadgePlan,
    when,
    door_id: str,
    result: str,
    *,
    planted: bool = False,
    anomaly_type: str | None = None,
) -> None:
    door = DOORS[door_id]
    rows.append(
        {
            "badge_id": plan.badge_id,
            "person_type": plan.person_type,
            "door_id": door.door_id,
            "zone": door.zone,
            "zone_sensitivity": door.zone_sensitivity,
            "occurred_at": when,
            "result": result,
            "planted_anomaly": planted,
            "anomaly_type": anomaly_type,
        }
    )


def _minute(
    rng: random.Random, start_hour: int, start_minute: int, end_hour: int, end_minute: int
) -> int:
    start = start_hour * 60 + start_minute
    end = end_hour * 60 + end_minute
    return rng.randint(start, end)


def _stamp(day: date, minute_of_day: int, second: int):
    return make_local(day.year, day.month, day.day, minute_of_day // 60, minute_of_day % 60, second)


def _check_counts(frame: pd.DataFrame) -> None:
    planted = frame[frame["planted_anomaly"]]
    counts = planted["anomaly_type"].value_counts().to_dict()
    if counts != EXPECTED_COUNTS:
        raise RuntimeError(f"planted counts drifted: {counts}")
