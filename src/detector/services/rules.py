"""Explainable rules over badge swipes.

Each rule returns a hit that names the swipes involved and a sentence an
analyst can read without opening the model. Rules only see swipe fields.
They do not see planted labels.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from detector.domain import RuleHit, Swipe
from detector.site import (
    CONCURRENT_WINDOW_SECONDS,
    DENIAL_BURST_MIN,
    DENIAL_BURST_WINDOW_SECONDS,
    FIRST_TIME_MIN_HISTORY,
    SENSITIVE_LEVELS,
    SEVERITY_RANK,
    STAFFED_END_HOUR,
    STAFFED_START_HOUR,
    distance_m,
    format_local,
    min_travel_seconds,
    to_local,
)

RULE_ORDER = {
    "concurrent_use": 0,
    "impossible_travel": 1,
    "off_hours_sensitive": 2,
    "denial_burst": 3,
    "first_time_sensitive_zone": 4,
    "isolation_forest": 5,
}


def detect_rules(swipes: list[Swipe]) -> list[RuleHit]:
    # Guards are expected at doors, including sensitive rooms. Patrol scoring
    # covers whether they walked the route. Access rules stay on everyone else.
    swipes = [swipe for swipe in swipes if swipe.person_type != "guard"]
    grouped = _group_by_badge(swipes)
    hits: list[RuleHit] = []
    hits.extend(detect_off_hours(swipes))
    for badge_swipes in grouped.values():
        hits.extend(detect_movement(badge_swipes))
        hits.extend(detect_denial_bursts(badge_swipes))
        hits.extend(detect_first_time_sensitive(badge_swipes))
    return merge_rule_hits(hits)


def detect_off_hours(swipes: list[Swipe]) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for swipe in swipes:
        if swipe.person_type == "guard":
            continue
        if swipe.result != "granted":
            continue
        if swipe.zone_sensitivity not in SENSITIVE_LEVELS:
            continue
        local = to_local(swipe.occurred_at)
        if STAFFED_START_HOUR <= local.hour < STAFFED_END_HOUR:
            continue
        if swipe.zone_sensitivity == "critical":
            severity, score = "critical", 0.96
        else:
            severity, score = "high", 0.88
        hits.append(
            RuleHit(
                badge_id=swipe.badge_id,
                event_ids=[swipe.event_id],
                rules=["off_hours_sensitive"],
                reasons=[
                    (
                        f"Granted entry to {swipe.zone} ({swipe.zone_sensitivity} sensitivity) "
                        f"at {format_local(swipe.occurred_at)}, outside staffed hours "
                        f"({STAFFED_START_HOUR:02d}:00-{STAFFED_END_HOUR:02d}:00 America/Chicago)."
                    )
                ],
                severity=severity,
                score=score,
            )
        )
    return hits


def detect_movement(swipes: list[Swipe]) -> list[RuleHit]:
    """Concurrent use and impossible travel on one badge, in time order.

    Two readers are concurrent when the gap is at most `CONCURRENT_WINDOW_SECONDS`
    and still shorter than the walk. A longer gap that beats the walk is
    impossible travel. A concurrent pair that is also too fast keeps both names.
    A short gap that a person could actually walk does not alert.
    """

    ordered = sorted(swipes, key=lambda swipe: (swipe.occurred_at, swipe.event_id))
    hits: list[RuleHit] = []
    cluster: list[Swipe] = []

    def flush_cluster() -> None:
        nonlocal cluster
        if len(cluster) >= 2:
            hits.append(_movement_hit(cluster, simultaneous=True))
        cluster = []

    for left, right in zip(ordered, ordered[1:], strict=False):
        gap = (right.occurred_at - left.occurred_at).total_seconds()
        needed = min_travel_seconds(left.door_id, right.door_id)
        too_fast = (
            left.door_id != right.door_id and needed is not None and gap >= 0 and gap < needed
        )
        simultaneous = too_fast and gap <= CONCURRENT_WINDOW_SECONDS
        if simultaneous:
            if cluster and cluster[-1].event_id == left.event_id:
                cluster.append(right)
            else:
                flush_cluster()
                cluster = [left, right]
            continue
        flush_cluster()
        if too_fast:
            hits.append(_movement_hit([left, right], simultaneous=False))
    flush_cluster()
    return hits


def detect_denial_bursts(swipes: list[Swipe]) -> list[RuleHit]:
    denied = [swipe for swipe in swipes if swipe.result == "denied"]
    denied.sort(key=lambda swipe: (swipe.occurred_at, swipe.event_id))
    hits: list[RuleHit] = []
    index = 0
    while index < len(denied):
        end = index
        while end + 1 < len(denied):
            span = (denied[end + 1].occurred_at - denied[index].occurred_at).total_seconds()
            if span > DENIAL_BURST_WINDOW_SECONDS:
                break
            end += 1
        count = end - index + 1
        if count >= DENIAL_BURST_MIN:
            cluster = denied[index : end + 1]
            first = cluster[0]
            last = cluster[-1]
            severity = "critical" if count >= 8 else "high"
            score = min(0.97, 0.62 + 0.05 * count)
            door_list = sorted({swipe.door_id for swipe in cluster})
            zone_list = sorted({swipe.zone for swipe in cluster})
            hits.append(
                RuleHit(
                    badge_id=first.badge_id,
                    event_ids=[swipe.event_id for swipe in cluster],
                    rules=["denial_burst"],
                    reasons=[
                        (
                            f"Badge {first.badge_id} recorded {count} denied attempts "
                            f"between {format_local(first.occurred_at)} and "
                            f"{format_local(last.occurred_at)} "
                            f"({', '.join(zone_list)}; doors {', '.join(door_list)}). "
                            f"The burst rule is {DENIAL_BURST_MIN} denials inside "
                            f"{DENIAL_BURST_WINDOW_SECONDS // 60} minutes."
                        )
                    ],
                    severity=severity,
                    score=score,
                )
            )
            index = end + 1
        else:
            index += 1
    return hits


def detect_first_time_sensitive(swipes: list[Swipe]) -> list[RuleHit]:
    ordered = sorted(swipes, key=lambda swipe: (swipe.occurred_at, swipe.event_id))
    seen: set[str] = set()
    hits: list[RuleHit] = []
    for history, swipe in enumerate(ordered):
        if (
            swipe.result == "granted"
            and swipe.zone_sensitivity in SENSITIVE_LEVELS
            and swipe.zone not in seen
            and history >= FIRST_TIME_MIN_HISTORY
        ):
            severity = "critical" if swipe.zone_sensitivity == "critical" else "high"
            score = 0.84 if swipe.zone_sensitivity == "critical" else 0.74
            hits.append(
                RuleHit(
                    badge_id=swipe.badge_id,
                    event_ids=[swipe.event_id],
                    rules=["first_time_sensitive_zone"],
                    reasons=[
                        (
                            f"First granted access to {swipe.zone} "
                            f"({swipe.zone_sensitivity} sensitivity) for badge {swipe.badge_id} "
                            f"at {format_local(swipe.occurred_at)}. "
                            f"{history} earlier swipes, none of them a grant for this zone."
                        )
                    ],
                    severity=severity,
                    score=score,
                )
            )
        if swipe.result == "granted":
            seen.add(swipe.zone)
    return hits


def merge_rule_hits(hits: list[RuleHit]) -> list[RuleHit]:
    """Collapse hits that share a swipe into one alert with every reason."""

    if not hits:
        return []
    parent = list(range(len(hits)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            parent[root_right] = root_left

    owners: dict[int, int] = {}
    for index, hit in enumerate(hits):
        for event_id in hit.event_ids:
            if event_id in owners:
                union(index, owners[event_id])
            else:
                owners[event_id] = index

    groups: dict[int, list[RuleHit]] = defaultdict(list)
    for index, hit in enumerate(hits):
        groups[find(index)].append(hit)

    merged = [_combine(group) for group in groups.values()]
    merged.sort(key=lambda hit: (min(hit.event_ids), hit.badge_id, hit.rules))
    return merged


def _combine(group: list[RuleHit]) -> RuleHit:
    ordered = sorted(group, key=lambda hit: _rule_rank(hit.rules[0] if hit.rules else ""))
    rules: list[str] = []
    reasons: list[str] = []
    event_ids: list[int] = []
    for hit in ordered:
        for rule in hit.rules:
            if rule not in rules:
                rules.append(rule)
        for reason in hit.reasons:
            if reason not in reasons:
                reasons.append(reason)
        for event_id in hit.event_ids:
            if event_id not in event_ids:
                event_ids.append(event_id)
    rules = sorted(rules, key=_rule_rank)
    severity = max((hit.severity for hit in group), key=lambda name: SEVERITY_RANK[name])
    return RuleHit(
        badge_id=group[0].badge_id,
        event_ids=sorted(event_ids),
        rules=rules,
        reasons=reasons,
        severity=severity,
        score=max(hit.score for hit in group),
        fingerprint_rules=list(rules),
    )


def _movement_hit(cluster: list[Swipe], *, simultaneous: bool) -> RuleHit:
    first, last = cluster[0], cluster[-1]
    gap = max(0.0, (last.occurred_at - first.occurred_at).total_seconds())
    distance = distance_m(first.door_id, last.door_id)
    needed = min_travel_seconds(first.door_id, last.door_id)
    rules = ["concurrent_use"]
    reasons = [
        (
            f"Badge {first.badge_id} presented at {first.zone} ({first.door_id}) and "
            f"{last.zone} ({last.door_id}) {gap:.0f} seconds apart"
            + (_distance_clause(distance, needed))
            + ". One card cannot be at both readers."
        )
    ]
    if needed is not None and gap < needed:
        rules.append("impossible_travel")
    severity = "critical"
    score = 0.98
    if not simultaneous:
        rules = ["impossible_travel"]
        reasons = [_impossible_reason(first, last, gap, distance, needed)]
        ratio = (needed / gap) if needed and gap else 1.0
        severity = "critical" if ratio >= 4 else "high"
        score = min(0.95, 0.72 + 0.04 * ratio)
    return RuleHit(
        badge_id=first.badge_id,
        event_ids=[swipe.event_id for swipe in cluster],
        rules=rules,
        reasons=reasons,
        severity=severity,
        score=score,
        fingerprint_rules=list(rules),
    )


def _impossible_reason(
    left: Swipe,
    right: Swipe,
    gap: float,
    distance: float | None,
    needed: float | None,
) -> str:
    distance_text = _distance_clause(distance, needed)
    return (
        f"Badge {left.badge_id} presented at {left.zone} ({left.door_id}) and "
        f"{right.zone} ({right.door_id}) {gap:.0f} seconds apart{distance_text}. "
        f"That is faster than {3.0:.1f} m/s, the brisk indoor pace used for this site."
    )


def _distance_clause(distance: float | None, needed: float | None) -> str:
    if distance is None or needed is None:
        return ""
    return f" ({distance:.0f} m; a walk would take at least {needed:.0f} seconds)"


def _group_by_badge(swipes: list[Swipe]) -> dict[str, list[Swipe]]:
    grouped: dict[str, list[Swipe]] = defaultdict(list)
    ordered = sorted(swipes, key=lambda swipe: (swipe.badge_id, swipe.occurred_at, swipe.event_id))
    for swipe in ordered:
        grouped[swipe.badge_id].append(swipe)
    return grouped


def _rule_rank(name: str) -> int:
    return RULE_ORDER.get(name, 50)


def anchor_time(swipes: list[Swipe]) -> datetime:
    return max(swipe.occurred_at for swipe in swipes)
