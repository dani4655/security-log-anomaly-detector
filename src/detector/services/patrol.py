"""Patrol quality from the doors a guard actually opened.

A route is an ordered list of readers and an expected interval. A shift is
scored from granted swipes inside that window. The score is 0-100. Alerts
reuse the access-alert table with patrol detector names.

A swipe shows that the card was presented at a reader. It does not show that
anyone inspected the room.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from detector.domain import PATROL_DETECTORS, RuleHit, Swipe
from detector.models import Alert, Event, PatrolRoute, PatrolShift
from detector.services.pipeline import replace_alerts, to_swipe
from detector.site import (
    DOORS,
    SENSITIVE_LEVELS,
    SENSITIVITY_RANK,
    as_utc,
    format_local,
    min_travel_seconds,
)

# Weights sum to 100. A rushed round subtracts RUSHED_PENALTY, then the score
# is clamped. Gap points fall from 1 to 0 as the longest quiet stretch grows
# from one interval to two.
COVERAGE_WEIGHT = 40
SENSITIVE_WEIGHT = 15
GAP_WEIGHT = 20
ORDER_WEIGHT = 15
ROUNDS_WEIGHT = 10
RUSHED_PENALTY = 25
GAP_ALERT_FACTOR = 1.5
CONCENTRATION_SHARE = 0.75
CONCENTRATION_COVERAGE = 0.5


@dataclass(frozen=True)
class RouteView:
    door_ids: tuple[str, ...]
    expected_interval_minutes: int
    name: str = "route"


@dataclass
class ShiftAnalysis:
    coverage_pct: float
    completed_rounds: int
    expected_rounds: int
    max_gap_minutes: float
    average_round_minutes: float | None
    route_order_adherence: float
    sensitive_zone_coverage_pct: float
    score: float
    findings: list[str]
    timeline: list[dict]
    hits: list[RuleHit]
    visited_doors: list[str]
    missed_doors: list[str]


def analyze_shift(
    route: RouteView,
    starts_at: datetime,
    ends_at: datetime,
    swipes: list[Swipe],
    *,
    badge_id: str,
    shift_id: int | None = None,
) -> ShiftAnalysis:
    """Score one guard shift. `swipes` may include other times; the window is applied here."""

    starts_at = as_utc(starts_at)
    ends_at = as_utc(ends_at)
    window = [
        swipe
        for swipe in swipes
        if swipe.badge_id == badge_id and starts_at <= as_utc(swipe.occurred_at) < ends_at
    ]
    window.sort(key=lambda swipe: (swipe.occurred_at, swipe.event_id))
    granted = [swipe for swipe in window if swipe.result == "granted"]
    route_doors = list(route.door_ids)
    route_set = set(route_doors)
    granted_on_route = [swipe for swipe in granted if swipe.door_id in route_set]
    visited = {swipe.door_id for swipe in granted_on_route}
    missed = [door_id for door_id in route_doors if door_id not in visited]
    coverage_ratio = len(visited) / len(route_doors) if route_doors else 0.0
    rounds = _completed_rounds(route_doors, granted_on_route)
    walk_seconds = _route_walk_seconds(route_doors)
    round_seconds = [
        (group[-1].occurred_at - group[0].occurred_at).total_seconds() for group in rounds
    ]
    rushed_flags = [duration < walk_seconds for duration in round_seconds]
    expected_rounds = _expected_rounds(starts_at, ends_at, route.expected_interval_minutes)
    gap_minutes, gap_start, gap_end, gap_ids = _max_gap(starts_at, ends_at, granted)
    adherence = _order_adherence(route_doors, granted_on_route)
    sensitive_ratio = _sensitive_coverage(route_doors, granted_on_route)
    average = round(sum(round_seconds) / len(round_seconds) / 60, 1) if round_seconds else None
    findings = _findings(
        route=route,
        visited=len(visited),
        coverage_ratio=coverage_ratio,
        completed=len(rounds),
        expected_rounds=expected_rounds,
        gap_minutes=gap_minutes,
        gap_start=gap_start,
        gap_end=gap_end,
        average=average,
        adherence=adherence,
        sensitive_ratio=sensitive_ratio,
        route_doors=route_doors,
        granted_on_route=granted_on_route,
        granted=granted,
        rounds=rounds,
        rushed_flags=rushed_flags,
        walk_seconds=walk_seconds,
        missed=missed,
        has_grant=bool(granted),
    )
    score = _score(
        has_grant=bool(granted),
        coverage_ratio=coverage_ratio,
        sensitive_ratio=sensitive_ratio,
        gap_minutes=gap_minutes,
        interval=route.expected_interval_minutes,
        adherence=adherence,
        completed=len(rounds),
        expected_rounds=expected_rounds,
        rushed=any(rushed_flags),
    )
    hits = _hits(
        route=route,
        badge_id=badge_id,
        shift_id=shift_id,
        starts_at=starts_at,
        ends_at=ends_at,
        granted=granted,
        granted_on_route=granted_on_route,
        missed=missed,
        coverage_ratio=coverage_ratio,
        gap_minutes=gap_minutes,
        gap_start=gap_start,
        gap_end=gap_end,
        gap_ids=gap_ids,
        rounds=rounds,
        rushed_flags=rushed_flags,
        walk_seconds=walk_seconds,
        findings_gap=_gap_sentence(route, gap_minutes, gap_start, gap_end),
    )
    return ShiftAnalysis(
        coverage_pct=round(coverage_ratio * 100, 1),
        completed_rounds=len(rounds),
        expected_rounds=expected_rounds,
        max_gap_minutes=round(gap_minutes, 1),
        average_round_minutes=average,
        route_order_adherence=round(adherence, 2),
        sensitive_zone_coverage_pct=round(sensitive_ratio * 100, 1),
        score=score,
        findings=findings,
        timeline=[_timeline_row(swipe, route_set) for swipe in window],
        hits=hits,
        visited_doors=sorted(visited, key=route_doors.index),
        missed_doors=missed,
    )


def sync_patrols(session: Session) -> int:
    """Recompute every shift and replace open patrol alerts. Reviewed alerts stay."""

    shift_count = session.scalar(select(func.count()).select_from(PatrolShift)) or 0
    if shift_count == 0:
        return 0
    routes = {route.id: route for route in session.scalars(select(PatrolRoute))}
    shifts = list(session.scalars(select(PatrolShift).order_by(PatrolShift.id)))
    badge_ids = {shift.badge_id for shift in shifts}
    events = list(
        session.scalars(
            select(Event).where(Event.badge_id.in_(badge_ids)).order_by(Event.occurred_at, Event.id)
        )
    )
    by_badge: dict[str, list[Swipe]] = {}
    for event in events:
        by_badge.setdefault(event.badge_id, []).append(to_swipe(event))

    hits: list[RuleHit] = []
    now = datetime.now(UTC)
    for shift in shifts:
        route = routes.get(shift.route_id)
        if route is None:
            continue
        analysis = analyze_shift(
            RouteView(
                door_ids=tuple(route.door_ids),
                expected_interval_minutes=route.expected_interval_minutes,
                name=route.name,
            ),
            shift.starts_at,
            shift.ends_at,
            by_badge.get(shift.badge_id, []),
            badge_id=shift.badge_id,
            shift_id=shift.id,
        )
        shift.coverage_pct = analysis.coverage_pct
        shift.completed_rounds = analysis.completed_rounds
        shift.expected_rounds = analysis.expected_rounds
        shift.max_gap_minutes = analysis.max_gap_minutes
        shift.average_round_minutes = analysis.average_round_minutes
        shift.route_order_adherence = analysis.route_order_adherence
        shift.sensitive_zone_coverage_pct = analysis.sensitive_zone_coverage_pct
        shift.score = analysis.score
        shift.findings = list(analysis.findings)
        shift.analyzed_at = now
        hits.extend(analysis.hits)
    return replace_alerts(session, hits, family="patrol")


def shift_timeline(session: Session, shift: PatrolShift, route: PatrolRoute) -> list[dict]:
    events = list(
        session.scalars(
            select(Event)
            .where(
                Event.badge_id == shift.badge_id,
                Event.occurred_at >= shift.starts_at,
                Event.occurred_at < shift.ends_at,
            )
            .order_by(Event.occurred_at, Event.id)
        )
    )
    route_set = set(route.door_ids)
    return [_timeline_row(to_swipe(event), route_set) for event in events]


def shift_alerts(session: Session, shift_id: int) -> list[Alert]:
    rows = list(
        session.scalars(
            select(Alert)
            .where(Alert.patrol_shift_id == shift_id)
            .order_by(Alert.occurred_at, Alert.id)
        )
    )
    return [row for row in rows if set(row.detectors or []) <= PATROL_DETECTORS]


def _completed_rounds(route: list[str], swipes: list[Swipe]) -> list[list[Swipe]]:
    needed = set(route)
    rounds: list[list[Swipe]] = []
    current: list[Swipe] = []
    seen: set[str] = set()
    for swipe in swipes:
        current.append(swipe)
        seen.add(swipe.door_id)
        if seen == needed:
            rounds.append(current)
            current = []
            seen = set()
    return rounds


def _route_walk_seconds(route: list[str]) -> float:
    total = 0.0
    for left, right in zip(route, route[1:], strict=False):
        seconds = min_travel_seconds(left, right)
        if seconds is not None:
            total += seconds
    return total


def _expected_rounds(starts_at: datetime, ends_at: datetime, interval: int) -> int:
    minutes = max(0.0, (ends_at - starts_at).total_seconds() / 60)
    if interval <= 0:
        return 1
    return max(1, int(round(minutes / interval)))


def _max_gap(
    starts_at: datetime, ends_at: datetime, granted: list[Swipe]
) -> tuple[float, datetime, datetime, list[int]]:
    points: list[tuple[datetime, int | None]] = [(starts_at, None)]
    points.extend((swipe.occurred_at, swipe.event_id) for swipe in granted)
    points.append((ends_at, None))
    best = 0.0
    start = starts_at
    end = ends_at
    ids: list[int] = []
    for left, right in zip(points, points[1:], strict=False):
        gap = (right[0] - left[0]).total_seconds() / 60
        if gap > best:
            best = gap
            start = left[0]
            end = right[0]
            ids = [event_id for event_id in (left[1], right[1]) if event_id is not None]
    return best, start, end, ids


def _order_adherence(route: list[str], swipes: list[Swipe]) -> float:
    if len(route) < 2:
        return 0.0
    collapsed: list[str] = []
    for swipe in swipes:
        if not collapsed or collapsed[-1] != swipe.door_id:
            collapsed.append(swipe.door_id)
    if len(collapsed) < 2:
        return 0.0
    nxt = {door_id: route[(index + 1) % len(route)] for index, door_id in enumerate(route)}
    pairs = zip(collapsed, collapsed[1:], strict=False)
    good = sum(1 for left, right in pairs if nxt[left] == right)
    return good / (len(collapsed) - 1)


def _sensitive_coverage(route: list[str], swipes: list[Swipe]) -> float:
    zones: dict[str, str] = {}
    for door_id in route:
        door = DOORS[door_id]
        if door.zone_sensitivity in SENSITIVE_LEVELS:
            zones[door.zone] = door.zone_sensitivity
    if not zones:
        return 1.0
    covered: set[str] = set()
    for swipe in swipes:
        door = DOORS.get(swipe.door_id)
        if door is not None and door.zone in zones:
            covered.add(door.zone)
    return len(covered) / len(zones)


def _score(
    *,
    has_grant: bool,
    coverage_ratio: float,
    sensitive_ratio: float,
    gap_minutes: float,
    interval: int,
    adherence: float,
    completed: int,
    expected_rounds: int,
    rushed: bool,
) -> float:
    if not has_grant:
        return 0.0
    if gap_minutes <= interval:
        gap_score = 1.0
    elif gap_minutes >= 2 * interval:
        gap_score = 0.0
    else:
        gap_score = 1 - (gap_minutes - interval) / interval
    round_score = min(1.0, completed / expected_rounds) if expected_rounds else 0.0
    raw = (
        COVERAGE_WEIGHT * coverage_ratio
        + SENSITIVE_WEIGHT * sensitive_ratio
        + GAP_WEIGHT * gap_score
        + ORDER_WEIGHT * adherence
        + ROUNDS_WEIGHT * round_score
    )
    if rushed:
        raw -= RUSHED_PENALTY
    return round(min(100.0, max(0.0, raw)), 1)


def _findings(
    *,
    route: RouteView,
    visited: int,
    coverage_ratio: float,
    completed: int,
    expected_rounds: int,
    gap_minutes: float,
    gap_start: datetime,
    gap_end: datetime,
    average: float | None,
    adherence: float,
    sensitive_ratio: float,
    route_doors: list[str],
    granted_on_route: list[Swipe],
    granted: list[Swipe],
    rounds: list[list[Swipe]],
    rushed_flags: list[bool],
    walk_seconds: float,
    missed: list[str],
    has_grant: bool,
) -> list[str]:
    if not has_grant:
        return [
            (
                f"No granted swipe during this shift, so {route.name} was not patrolled "
                "from the readers on the route."
            )
        ]
    lines = [
        (
            f"Visited {visited} of {len(route_doors)} route doors "
            f"({round(coverage_ratio * 100, 1):.1f}% coverage)."
        ),
        (
            f"Completed {completed} rounds; about {expected_rounds} are expected "
            f"at a {route.expected_interval_minutes}-minute interval."
        ),
        _gap_sentence(route, gap_minutes, gap_start, gap_end),
    ]
    if average is not None:
        lines.append(f"Average completed round took {average:.1f} minutes.")
    pairs = _transition_counts(route_doors, granted_on_route)
    if pairs is None:
        lines.append("Route-order adherence is 0: the guard never moved to a second route door.")
    else:
        good, total = pairs
        lines.append(
            f"Route-order adherence was {adherence:.2f}: {good} of {total} door changes "
            "followed the route."
        )
    lines.append(_sensitive_sentence(route_doors, sensitive_ratio, granted_on_route))
    if missed:
        names = ", ".join(_door_label(door_id) for door_id in missed)
        lines.append(f"Not opened on this shift: {names}.")
    share, zone = _concentration(granted)
    if share >= CONCENTRATION_SHARE and coverage_ratio < CONCENTRATION_COVERAGE:
        lines.append(f"Patrol stayed in {zone}: {share:.0%} of granted swipes were at that zone.")
    for index, (group, rushed) in enumerate(zip(rounds, rushed_flags, strict=True), start=1):
        if not rushed:
            continue
        duration = (group[-1].occurred_at - group[0].occurred_at).total_seconds()
        lines.append(
            f"Round {index} of {route.name} covered every door in {duration:.0f} seconds. "
            f"Walking that route at 3 m/s takes at least {walk_seconds:.0f} seconds."
        )
    return lines


def _gap_sentence(
    route: RouteView, gap_minutes: float, gap_start: datetime, gap_end: datetime
) -> str:
    return (
        f"Longest gap without a granted swipe was {gap_minutes:.0f} minutes, "
        f"from {format_local(gap_start)} to {format_local(gap_end)}. "
        f"The route interval is {route.expected_interval_minutes} minutes."
    )


def _sensitive_sentence(route: list[str], ratio: float, swipes: list[Swipe]) -> str:
    zones = []
    seen: set[str] = set()
    for door_id in route:
        door = DOORS[door_id]
        if door.zone_sensitivity not in SENSITIVE_LEVELS or door.zone in seen:
            continue
        seen.add(door.zone)
        zones.append(door.zone)
    if not zones:
        return "This route has no high or critical zone, so sensitive coverage is not applicable."
    covered: set[str] = set()
    for swipe in swipes:
        door = DOORS.get(swipe.door_id)
        if door is not None and door.zone in seen:
            covered.add(door.zone)
    parts = [f"{zone} {'covered' if zone in covered else 'missed'}" for zone in zones]
    return f"Sensitive-zone coverage was {round(ratio * 100, 1):.1f}%: " + "; ".join(parts) + "."


def _transition_counts(route: list[str], swipes: list[Swipe]) -> tuple[int, int] | None:
    collapsed: list[str] = []
    for swipe in swipes:
        if not collapsed or collapsed[-1] != swipe.door_id:
            collapsed.append(swipe.door_id)
    if len(collapsed) < 2:
        return None
    nxt = {door_id: route[(index + 1) % len(route)] for index, door_id in enumerate(route)}
    pairs = zip(collapsed, collapsed[1:], strict=False)
    good = sum(1 for left, right in pairs if nxt[left] == right)
    return good, len(collapsed) - 1


def _concentration(granted: list[Swipe]) -> tuple[float, str]:
    if not granted:
        return 0.0, ""
    counts: dict[str, int] = {}
    for swipe in granted:
        counts[swipe.zone] = counts.get(swipe.zone, 0) + 1
    zone, count = max(counts.items(), key=lambda item: item[1])
    return count / len(granted), zone


def _hits(
    *,
    route: RouteView,
    badge_id: str,
    shift_id: int | None,
    starts_at: datetime,
    ends_at: datetime,
    granted: list[Swipe],
    granted_on_route: list[Swipe],
    missed: list[str],
    coverage_ratio: float,
    gap_minutes: float,
    gap_start: datetime,
    gap_end: datetime,
    gap_ids: list[int],
    rounds: list[list[Swipe]],
    rushed_flags: list[bool],
    walk_seconds: float,
    findings_gap: str,
) -> list[RuleHit]:
    if shift_id is None:
        return []
    identity_prefix = f"shift:{shift_id}"
    if not granted:
        door = DOORS[route.door_ids[0]]
        return [
            RuleHit(
                badge_id=badge_id,
                event_ids=[],
                rules=["no_patrol_in_shift"],
                reasons=[
                    (
                        f"Guard {badge_id} has no granted swipe between {format_local(starts_at)} "
                        f"and {format_local(ends_at)}. Route {route.name} was not walked."
                    )
                ],
                severity="high",
                score=0.92,
                zone=door.zone,
                door_id=door.door_id,
                zone_sensitivity=door.zone_sensitivity,
                occurred_at=ends_at,
                identity=f"{identity_prefix}:none",
                patrol_shift_id=shift_id,
            )
        ]
    hits: list[RuleHit] = []
    interval = route.expected_interval_minutes
    if gap_minutes > interval * GAP_ALERT_FACTOR:
        anchor = _anchor(granted, gap_ids)
        severity = "high" if gap_minutes >= 2 * interval else "medium"
        hits.append(
            RuleHit(
                badge_id=badge_id,
                event_ids=gap_ids or [anchor.event_id],
                rules=["patrol_gap"],
                reasons=[findings_gap],
                severity=severity,
                score=round(min(1.0, gap_minutes / (2 * interval)), 4),
                zone=anchor.zone,
                door_id=anchor.door_id,
                zone_sensitivity=anchor.zone_sensitivity,
                occurred_at=gap_end,
                identity=f"{identity_prefix}:gap",
                patrol_shift_id=shift_id,
            )
        )
    if missed:
        primary = max(
            missed,
            key=lambda door_id: (
                SENSITIVITY_RANK[DOORS[door_id].zone_sensitivity],
                -route.door_ids.index(door_id),
            ),
        )
        door = DOORS[primary]
        sensitive_missed = any(
            DOORS[door_id].zone_sensitivity in SENSITIVE_LEVELS for door_id in missed
        )
        names = ", ".join(_door_label(door_id) for door_id in missed)
        share, zone = _concentration(granted)
        extra = ""
        if share >= CONCENTRATION_SHARE and coverage_ratio < CONCENTRATION_COVERAGE:
            extra = f" {share:.0%} of granted swipes were at {zone}."
        hits.append(
            RuleHit(
                badge_id=badge_id,
                event_ids=[swipe.event_id for swipe in granted_on_route],
                rules=["zone_not_patrolled"],
                reasons=[
                    (
                        f"Route {route.name} missed {names} between {format_local(starts_at)} "
                        f"and {format_local(ends_at)}.{extra}"
                    )
                ],
                severity="high" if sensitive_missed else "medium",
                score=0.84 if sensitive_missed else 0.62,
                zone=door.zone,
                door_id=door.door_id,
                zone_sensitivity=door.zone_sensitivity,
                occurred_at=ends_at,
                identity=f"{identity_prefix}:missed",
                patrol_shift_id=shift_id,
            )
        )
    for index, (group, rushed) in enumerate(zip(rounds, rushed_flags, strict=True), start=1):
        if not rushed:
            continue
        duration = (group[-1].occurred_at - group[0].occurred_at).total_seconds()
        last = group[-1]
        hits.append(
            RuleHit(
                badge_id=badge_id,
                event_ids=[swipe.event_id for swipe in group],
                rules=["rushed_round"],
                reasons=[
                    (
                        f"Round {index} of {route.name} covered every door in "
                        f"{duration:.0f} seconds. Walking that route at 3 m/s takes "
                        f"at least {walk_seconds:.0f} seconds."
                    )
                ],
                severity="high",
                score=0.9,
                zone=last.zone,
                door_id=last.door_id,
                zone_sensitivity=last.zone_sensitivity,
                occurred_at=last.occurred_at,
                identity=f"{identity_prefix}:rushed:{index}",
                patrol_shift_id=shift_id,
            )
        )
    return hits


def _anchor(granted: list[Swipe], gap_ids: list[int]) -> Swipe:
    if gap_ids:
        for swipe in granted:
            if swipe.event_id == gap_ids[-1]:
                return swipe
    return granted[-1] if granted else granted[0]


def _door_label(door_id: str) -> str:
    door = DOORS[door_id]
    return f"{door.zone} ({door.door_id}, {door.zone_sensitivity})"


def _timeline_row(swipe: Swipe, route_set: set[str]) -> dict:
    return {
        "event_id": swipe.event_id,
        "occurred_at": swipe.occurred_at,
        "door_id": swipe.door_id,
        "zone": swipe.zone,
        "zone_sensitivity": swipe.zone_sensitivity,
        "result": swipe.result,
        "on_route": swipe.door_id in route_set,
    }
