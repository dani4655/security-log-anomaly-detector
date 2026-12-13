"""Badge profiles for an analyst looking at one credential."""

from __future__ import annotations

from collections import Counter

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from detector.models import Alert, Event
from detector.site import as_utc, to_local


def build_profile(session: Session, badge_id: str) -> dict | None:
    events = list(
        session.scalars(
            select(Event).where(Event.badge_id == badge_id).order_by(Event.occurred_at, Event.id)
        )
    )
    if not events:
        return None
    person_type = Counter(event.person_type for event in events).most_common(1)[0][0]
    granted = sum(1 for event in events if event.result == "granted")
    denied = len(events) - granted
    hours = [to_local(event.occurred_at).hour for event in events]
    hour_counts = Counter(hours)
    zone_counts: Counter[tuple[str, str]] = Counter()
    for event in events:
        zone_counts[(event.zone, event.zone_sensitivity)] += 1
    zones = [
        {"zone": zone, "zone_sensitivity": sensitivity, "visits": visits}
        for (zone, sensitivity), visits in zone_counts.most_common()
    ]
    doors = sorted({event.door_id for event in events})
    alert_count = (
        session.scalar(select(func.count()).select_from(Alert).where(Alert.badge_id == badge_id))
        or 0
    )
    open_count = (
        session.scalar(
            select(func.count())
            .select_from(Alert)
            .where(
                Alert.badge_id == badge_id,
                Alert.status == "open",
                Alert.suppressed.is_(False),
            )
        )
        or 0
    )
    return {
        "badge_id": badge_id,
        "person_type": person_type,
        "event_count": len(events),
        "granted_count": granted,
        "denied_count": denied,
        "denial_rate": round(denied / len(events), 4),
        "first_seen": as_utc(events[0].occurred_at),
        "last_seen": as_utc(events[-1].occurred_at),
        "zones": zones,
        "doors": doors,
        "active_hours": sorted(hour_counts),
        "busiest_hour": hour_counts.most_common(1)[0][0],
        "alert_count": int(alert_count),
        "open_alert_count": int(open_count),
    }
