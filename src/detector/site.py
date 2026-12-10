"""Layout of the fictional Glassmere Campus used by the detector.

Coordinates are meters on a flat site plan. Travel rules use straight-line
distance and a brisk indoor pace. Nothing here refers to a real facility.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

SITE_NAME = "Glassmere Campus"
SITE_TIMEZONE = ZoneInfo("America/Chicago")

# Staffed desk hours in site-local time. The off-hours rule uses this window.
STAFFED_START_HOUR = 6
STAFFED_END_HOUR = 20

# A person moving between readers faster than this is not plausible on foot.
MAX_PLAUSIBLE_SPEED_MPS = 3.0

# Two different readers inside this window are treated as one card in two places.
CONCURRENT_WINDOW_SECONDS = 20

DENIAL_BURST_WINDOW_SECONDS = 10 * 60
DENIAL_BURST_MIN = 5

# First-time sensitive access needs an established badge, not a brand-new hire
# walking into their own server hall on morning one.
FIRST_TIME_MIN_HISTORY = 8

SENSITIVITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SENSITIVE_LEVELS = frozenset({"high", "critical"})

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class Door:
    door_id: str
    zone: str
    zone_sensitivity: str
    x_m: float
    y_m: float


# Site-access-manager demo seed (V1000) and docs/events.md. Sensitivity is the
# contract translation of PUBLIC, CONTROLLED, RESTRICTED, and CRITICAL. HFC is
# the demo site code, used when a gate read has no zone. One gate serves every
# zone, so each pair is its own reader.
SAM_ZONES = (
    ("LOBBY", "low", 0.0),
    ("PRODUCTION", "medium", 90.0),
    ("CLEANROOM", "high", 210.0),
    ("DATA_HALL", "critical", 460.0),
    ("HFC", "low", -30.0),
)
SAM_GATES = (
    ("Gate A", "GA", 200.0),
    ("Gate B", "GB", 260.0),
)


def sam_doors() -> list[Door]:
    doors: list[Door] = []
    for _reader, prefix, y_m in SAM_GATES:
        for zone, sensitivity, x_m in SAM_ZONES:
            doors.append(Door(f"{prefix}-{zone}", zone, sensitivity, x_m, y_m))
    return doors


def sam_reader(reader_id: str, site_zone: str) -> Door | None:
    """Catalog door for a SAM gate name and zone code, if this demo defines one."""

    for reader, prefix, y_m in SAM_GATES:
        if reader != reader_id:
            continue
        for zone, sensitivity, x_m in SAM_ZONES:
            if zone == site_zone:
                return Door(f"{prefix}-{zone}", zone, sensitivity, x_m, y_m)
    return None


def _catalog() -> dict[str, Door]:
    doors = [
        Door("HC-A1", "Atrium", "low", 0, 0),
        Door("HC-A2", "Cafe", "low", 25, 15),
        Door("HC-N1", "Office North", "low", 20, 55),
        Door("HC-S1", "Office South", "low", 30, -40),
        Door("HC-W1", "Workshop", "medium", 90, 20),
        Door("HC-L2", "Lab 200", "medium", 210, 30),
        Door("HC-L3", "Lab 300", "medium", 240, -10),
        Door("HC-H1", "Server Hall", "high", 460, 15),
        Door("HC-H2", "Records Cage", "high", 490, 70),
        Door("HC-C1", "Isolation Suite", "critical", 510, -35),
        *sam_doors(),
    ]
    return {door.door_id: door for door in doors}


DOORS = _catalog()


def get_door(door_id: str) -> Door | None:
    return DOORS.get(door_id)


def distance_m(door_a: str, door_b: str) -> float | None:
    left = DOORS.get(door_a)
    right = DOORS.get(door_b)
    if left is None or right is None:
        return None
    return math.hypot(left.x_m - right.x_m, left.y_m - right.y_m)


def min_travel_seconds(door_a: str, door_b: str) -> float | None:
    distance = distance_m(door_a, door_b)
    if distance is None:
        return None
    return distance / MAX_PLAUSIBLE_SPEED_MPS


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def to_local(value: datetime) -> datetime:
    return as_utc(value).astimezone(SITE_TIMEZONE)


def make_local(
    year: int,
    month: int,
    day: int,
    hour: int,
    minute: int,
    second: int = 0,
) -> datetime:
    local = datetime(year, month, day, hour, minute, second, tzinfo=SITE_TIMEZONE)
    return local.astimezone(UTC)


def format_local(value: datetime) -> str:
    return to_local(value).strftime("%Y-%m-%d %H:%M") + " America/Chicago"
