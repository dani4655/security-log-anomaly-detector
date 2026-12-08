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
    by_id = {plan.badge_id: plan for plan in plans}

    facilities_nights = [
        ("EMP-029", 2026, 1, 20, 2, 10, "HC-H1"),
        ("EMP-029", 2026, 1, 22, 3, 5, "HC-H1"),
        ("EMP-030", 2026, 1, 20, 2, 22, "HC-H1"),
        ("EMP-030", 2026, 1, 22, 3, 18, "HC-H1"),
        ("EMP-031", 2026, 1, 20, 2, 40, "HC-H2"),
        ("EMP-031", 2026, 1, 22, 1, 55, "HC-H1"),
        ("EMP-032", 2026, 1, 20, 3, 12, "HC-H2"),
        ("EMP-032", 2026, 1, 22, 2, 48, "HC-H1"),
        ("EMP-001", 2026, 1, 21, 2, 14, "HC-C1"),
        ("EMP-002", 2026, 1, 21, 2, 36, "HC-C1"),
        ("EMP-003", 2026, 1, 21, 3, 2, "HC-C1"),
        ("EMP-004", 2026, 1, 21, 1, 47, "HC-C1"),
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

    travel_badges = [f"EMP-{number:03d}" for number in range(5, 13)] + ["CON-001", "CON-002"]
    for index, badge_id in enumerate(travel_badges):
        start = make_local(2026, 1, 21, 10, 10, index)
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

    share_badges = [f"EMP-{number:03d}" for number in range(13, 21)] + ["EMP-021", "EMP-022"]
    for index, badge_id in enumerate(share_badges):
        start = make_local(2026, 1, 22, 15, 10, index)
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

    burst_badges = [f"EMP-{number:03d}" for number in range(23, 29)] + ["CON-003", "CON-004"]
    for index, badge_id in enumerate(burst_badges):
        start = make_local(2026, 1, 20, 23, 5, 0) + timedelta(minutes=index)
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

    for index, number in enumerate(range(13, 21)):
        badge_id = f"EMP-{number:03d}"
        _add(
            rows,
            by_id[badge_id],
            make_local(2026, 1, 20, 11, 10, index),
            "HC-C1",
            "granted",
            planted=True,
            anomaly_type="first_time_zone",
        )

    odd_badges = ["CON-005", "CON-006", "CON-007", "CON-008", "EMP-021", "EMP-022"]
    for index, badge_id in enumerate(odd_badges):
        _add(
            rows,
            by_id[badge_id],
            make_local(2026, 1, 21, 19, 40, index),
            "HC-W1",
            "granted",
            planted=True,
            anomaly_type="odd_hour",
        )

    for index, number in enumerate(range(1, 5)):
        badge_id = f"EMP-{number:03d}"
        plan = by_id[badge_id]
        _add(
            rows,
            plan,
            make_local(2026, 1, 17, 10, 30, index),
            plan.home_door,
            "granted",
            planted=True,
            anomaly_type="weekend_access",
        )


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
