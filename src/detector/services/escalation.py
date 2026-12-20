"""SLA sweep that escalates open, unacknowledged alerts at most once.

An alert escalates when it is still `open`, `escalated_at` is null, and
`created_at` is older than the configured SLA for its severity. A severity
whose SLA minutes are 0 is not escalated. The timestamp and the
`alert.escalated` deliveries are written in one transaction.
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.config import get_settings
from detector.models import Alert
from detector.services.prometheus_metrics import ALERT_ESCALATIONS
from detector.services.webhooks import enqueue_escalated_alerts, utcnow
from detector.site import as_utc


def sla_minutes_for(severity: str) -> int:
    settings = get_settings()
    mapping = {
        "critical": settings.webhook_sla_critical_minutes,
        "high": settings.webhook_sla_high_minutes,
        "medium": settings.webhook_sla_medium_minutes,
        "low": settings.webhook_sla_low_minutes,
    }
    return int(mapping.get(severity, 0))


def escalate_due_alerts(session: Session) -> dict[str, int]:
    """Mark overdue open alerts and enqueue escalation deliveries.

    Acknowledged, false-positive, and already escalated rows are left alone.
    Running the sweep again does not enqueue a second `alert.escalated` row.
    """

    now = utcnow()
    candidates = list(
        session.scalars(
            select(Alert).where(
                Alert.status == "open",
                Alert.escalated_at.is_(None),
                Alert.suppressed.is_(False),
            )
        )
    )
    due: list[Alert] = []
    for alert in candidates:
        minutes = sla_minutes_for(alert.severity)
        if minutes <= 0:
            continue
        created = as_utc(alert.created_at)
        if created <= now - timedelta(minutes=minutes):
            due.append(alert)
    for alert in due:
        alert.escalated_at = now
        alert.updated_at = now
        ALERT_ESCALATIONS.labels(severity=alert.severity).inc()
    session.flush()
    enqueued = enqueue_escalated_alerts(session, due)
    return {"escalated": len(due), "deliveries_enqueued": enqueued}
