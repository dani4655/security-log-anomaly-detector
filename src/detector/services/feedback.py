"""Analyst feedback: false-positive event ids and suppression matching.

A suppression rule never deletes an alert. While it is active and the alert
falls in its window and scope, the alert row stays and `suppressed` is true.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.models import Alert, Suppression
from detector.site import as_utc


def false_positive_event_ids(session: Session) -> set[int]:
    """Event ids on alerts an analyst has confirmed as false positives."""

    ids: set[int] = set()
    alerts = session.scalars(select(Alert).where(Alert.status == "false_positive"))
    for alert in alerts:
        for event_id in alert.event_ids or []:
            ids.add(int(event_id))
    return ids


def suppression_matches(rule: Suppression, alert: Alert, now: datetime) -> bool:
    """True when the rule is unexpired and covers this alert's scope and time.

    The window is inclusive on both ends. The rule stops matching at
    `expires_at` exactly.
    """

    if as_utc(rule.expires_at) <= as_utc(now):
        return False
    occurred = as_utc(alert.occurred_at)
    if occurred < as_utc(rule.starts_at) or occurred > as_utc(rule.ends_at):
        return False
    if rule.badge_id is not None:
        return alert.badge_id == rule.badge_id
    if rule.door_id is not None:
        return alert.door_id == rule.door_id
    if rule.zone is not None:
        return alert.zone == rule.zone
    return False


def apply_suppressions(session: Session, *, now: datetime | None = None) -> int:
    """Recompute `suppressed` on every alert. Returns how many rows changed."""

    moment = now or datetime.now(UTC)
    rules = list(session.scalars(select(Suppression)))
    alerts = list(session.scalars(select(Alert)))
    changed = 0
    for alert in alerts:
        flag = any(suppression_matches(rule, alert, moment) for rule in rules)
        if alert.suppressed != flag:
            alert.suppressed = flag
            alert.updated_at = moment
            changed += 1
    session.flush()
    return changed
