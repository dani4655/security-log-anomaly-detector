"""Fixed guard shifts for the patrol demo.

The schedule is not random. Good rounds walk the route with three minutes
between readers, which is slower than a 3 m/s walk. Planted problems are
separate shifts so a test can name the detector that should fire.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import date, datetime, timedelta

import pandas as pd
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from detector.models import PatrolRoute, PatrolShift
from detector.services.ingest import insert_frame
from detector.services.patrol import sync_patrols
from detector.site import DOORS, make_local

logger = logging.getLogger(__name__)

ROUTE_NAME = "Perimeter"
ROUTE_DOORS = ("HC-A1", "HC-N1", "HC-W1", "HC-L2", "HC-H1", "HC-C1")
INTERVAL_MINUTES = 90
STEP_SECONDS = 180
RUSHED_STEP_SECONDS = 20

GOOD_STARTS = ((8, 10), (9, 40), (11, 10), (12, 40), (14, 20))
RUSHED_STARTS = ((8, 10), (9, 40), (11, 10), (12, 40), (14, 10))

# Detector names expected on each guard after analysis. GRD-001 has three
# clean shifts, so the set is empty.
EXPECTED_ALERTS = {
    "GRD-001": frozenset(),
    "GRD-002": frozenset({"zone_not_patrolled"}),
    "GRD-003": frozenset({"patrol_gap"}),
    "GRD-004": frozenset({"rushed_round"}),
    "GRD-005": frozenset({"zone_not_patrolled"}),
    "GRD-006": frozenset({"no_patrol_in_shift"}),
}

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


@dataclass(frozen=True)
class ShiftPlan:
    badge_id: str
    starts_at: datetime
    ends_at: datetime


def build_patrol_plan() -> tuple[list[ShiftPlan], pd.DataFrame]:
    rows: list[dict] = []
    shifts: list[ShiftPlan] = []
    for day_number in (6, 7, 8):
        day = date(2026, 1, day_number)
        shifts.append(ShiftPlan("GRD-001", *_day_window(day)))
        _add_rounds(rows, "GRD-001", day, GOOD_STARTS, ROUTE_DOORS, STEP_SECONDS)

    skipped_day = date(2026, 1, 6)
    shifts.append(ShiftPlan("GRD-002", *_day_window(skipped_day)))
    _add_rounds(
        rows,
        "GRD-002",
        skipped_day,
        GOOD_STARTS,
        ROUTE_DOORS[:4],
        STEP_SECONDS,
    )

    gap_day = date(2026, 1, 6)
    shifts.append(ShiftPlan("GRD-003", *_day_window(gap_day)))
    _add_rounds(rows, "GRD-003", gap_day, GOOD_STARTS[:1], ROUTE_DOORS, STEP_SECONDS)
    _add(rows, "GRD-003", make_local(2026, 1, 6, 15, 40), "HC-A1")

    rushed_day = date(2026, 1, 6)
    shifts.append(ShiftPlan("GRD-004", *_day_window(rushed_day)))
    _add_rounds(rows, "GRD-004", rushed_day, RUSHED_STARTS, ROUTE_DOORS, RUSHED_STEP_SECONDS)

    concentrated_day = date(2026, 1, 6)
    shifts.append(ShiftPlan("GRD-005", *_day_window(concentrated_day)))
    moment = make_local(2026, 1, 6, 8, 20)
    while moment < make_local(2026, 1, 6, 16, 0):
        _add(rows, "GRD-005", moment, "HC-A1")
        moment += timedelta(minutes=40)

    night_start = make_local(2026, 1, 6, 22, 0)
    night_end = make_local(2026, 1, 7, 6, 0)
    shifts.append(ShiftPlan("GRD-006", night_start, night_end))

    frame = pd.DataFrame(rows, columns=COLUMNS)
    frame["occurred_at"] = pd.to_datetime(frame["occurred_at"], utc=True)
    frame["planted_anomaly"] = frame["planted_anomaly"].astype(bool)
    frame = frame.sort_values(["occurred_at", "badge_id", "door_id"], kind="mergesort").reset_index(
        drop=True
    )
    return shifts, frame


def install_patrol_demo(session: Session, *, analyze: bool = True) -> bool:
    """Insert the fixed routes, shifts, and guard swipes. No-op if a route exists.

    `analyze=False` leaves scores empty so the caller can write access alerts
    first. Patrol alert ids then sit after the access alerts.
    """

    existing = session.scalar(select(func.count()).select_from(PatrolRoute)) or 0
    if existing:
        return False
    shifts, frame = build_patrol_plan()
    route = PatrolRoute(
        name=ROUTE_NAME,
        expected_interval_minutes=INTERVAL_MINUTES,
        door_ids=list(ROUTE_DOORS),
    )
    session.add(route)
    session.flush()
    for plan in shifts:
        session.add(
            PatrolShift(
                badge_id=plan.badge_id,
                route_id=route.id,
                starts_at=plan.starts_at,
                ends_at=plan.ends_at,
                findings=[],
            )
        )
    insert_frame(session, frame, source="seed")
    session.flush()
    created = sync_patrols(session) if analyze else 0
    logger.info(
        "seeded patrol route %s with %s shifts and %s guard swipes; alerts=%s",
        ROUTE_NAME,
        len(shifts),
        len(frame),
        created,
    )
    return True


def summarize_patrol(frame: pd.DataFrame, shifts: list[ShiftPlan]) -> str:
    lines = [
        f"guard_events={len(frame)} shifts={len(shifts)} badges={frame['badge_id'].nunique() + 1}"
    ]
    for badge_id, detectors in EXPECTED_ALERTS.items():
        label = ", ".join(sorted(detectors)) if detectors else "clean"
        lines.append(f"  {badge_id}: {label}")
    return "\n".join(lines)


def _day_window(day: date) -> tuple[datetime, datetime]:
    return make_local(day.year, day.month, day.day, 8, 0), make_local(
        day.year, day.month, day.day, 16, 0
    )


def _add_rounds(
    rows: list[dict],
    badge_id: str,
    day: date,
    starts: tuple[tuple[int, int], ...],
    doors: tuple[str, ...],
    step_seconds: int,
) -> None:
    for hour, minute in starts:
        start = make_local(day.year, day.month, day.day, hour, minute)
        for index, door_id in enumerate(doors):
            _add(rows, badge_id, start + timedelta(seconds=step_seconds * index), door_id)


def _add(rows: list[dict], badge_id: str, when: datetime, door_id: str) -> None:
    door = DOORS[door_id]
    rows.append(
        {
            "badge_id": badge_id,
            "person_type": "guard",
            "door_id": door.door_id,
            "zone": door.zone,
            "zone_sensitivity": door.zone_sensitivity,
            "occurred_at": when,
            "result": "granted",
            "planted_anomaly": False,
            "anomaly_type": None,
        }
    )
