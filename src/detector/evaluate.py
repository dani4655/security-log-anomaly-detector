"""Train, simulate analyst feedback, retrain, and compare the holdout.

Usage: ``python -m detector.evaluate``

The command loads the seed-42 log into a fresh SQLite file, fits v1 on the
events before the last week, then acts as an analyst on the training window
only. An access alert is marked ``false_positive`` when every event on it is
unlabeled. The reason is ``maintenance`` for a night workshop round,
``known_shift_pattern`` for an early shift on a low door, and ``other``
otherwise. A badge-scoped suppression is created only when that badge has no
planted event anywhere, so a true anomaly is not covered. The window runs from
that badge's first swipe through 14 days after the holdout cut, which includes
the holdout week and then stops. It is one absolute interval, not a daily
schedule. The rule expires 30 days after the later of that horizon and the
clock, so it is active for this run and not permanent.

v2 is the next fit. Confirmed false-positive events in the training window
are excluded from IsolationForest. They are not down-weighted. Rules do not
read the feedback. Detector metrics still count a suppressed alert. Operational
metrics are what an analyst sees: access alerts with ``suppressed`` false.
"""

from __future__ import annotations

import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.db import Base, get_engine, reset_engine, session_scope
from detector.domain import PATROL_DETECTORS
from detector.models import Alert, Event, Suppression
from detector.services.feedback import apply_suppressions
from detector.services.ingest import insert_frame
from detector.services.metrics import access_flagged_ids, holdout_start_for, metrics_for_window
from detector.services.model import load_bundle, score_events
from detector.services.pipeline import events_frame, model_events
from detector.services.training import run_training
from detector.site import as_utc, to_local
from detector.synthetic import generate_events

SUPPRESSION_HORIZON_DAYS = 14
SUPPRESSION_EXPIRY_DAYS = 30
ANALYST = "analyst-1"

_NOTES = {
    "maintenance": "Night maintenance crew on a known round. Not an intrusion.",
    "known_shift_pattern": "Known early shift on this badge. Not an intrusion.",
    "other": "Analyst confirmed this training-window alert is not an intrusion.",
}


def run_feedback_evaluation(session: Session) -> dict:
    """Fit v1, apply training-window feedback, fit v2, and return both scores."""

    v1_metrics = run_training(session)
    v1 = _capture(session, v1_metrics)
    v1["model_only"] = _model_only(session, access_flagged_ids(_access_alerts(_alerts(session))))
    sample_alert = _sample_alert(session)
    feedback = apply_analyst_feedback(session)
    v2_metrics = run_training(session)
    v2 = _capture(session, v2_metrics)
    hidden = hidden_planted(session)
    occupants = [event for event in session.scalars(select(Event)) if event.person_type != "guard"]
    cutoff = holdout_start_for([event.occurred_at for event in occupants])
    return {
        "window_start": as_utc(min(event.occurred_at for event in occupants)).isoformat(),
        "holdout_start": as_utc(cutoff).isoformat(),
        "event_count": len(list(session.scalars(select(Event)))),
        "occupant_events": len(occupants),
        "badge_count": len({event.badge_id for event in occupants}),
        "planted_events": sum(1 for event in occupants if event.planted_anomaly),
        "v1": v1,
        "feedback": feedback,
        "v2": v2,
        "hidden_planted": hidden,
        "residual_false_positives": _residual_false_positives(session, cutoff),
        "sample_alert": sample_alert,
    }


def apply_analyst_feedback(session: Session) -> dict:
    """Mark benign training-window alerts and suppress safe badges."""

    events = {event.id: event for event in session.scalars(select(Event))}
    occupants = [event for event in events.values() if event.person_type != "guard"]
    cutoff = holdout_start_for([event.occurred_at for event in occupants])
    planted_badges = {event.badge_id for event in occupants if event.planted_anomaly}
    marked_by_reason: dict[str, int] = {}
    skipped_planted_alerts = 0
    skipped_mixed = 0
    marked_by_badge: dict[str, list[Alert]] = {}

    for alert in _access_alerts(_alerts(session)):
        if as_utc(alert.occurred_at) >= cutoff:
            continue
        event_ids = [int(event_id) for event_id in alert.event_ids or []]
        if not event_ids or any(event_id not in events for event_id in event_ids):
            continue
        planted_rows = [event_id for event_id in event_ids if events[event_id].planted_anomaly]
        if planted_rows:
            skipped_planted_alerts += 1
            if len(planted_rows) != len(event_ids):
                skipped_mixed += 1
            continue
        reason = feedback_reason(alert, events)
        alert.status = "false_positive"
        alert.feedback_reason = reason
        alert.note = _NOTES[reason]
        marked_by_reason[reason] = marked_by_reason.get(reason, 0) + 1
        marked_by_badge.setdefault(alert.badge_id, []).append(alert)

    horizon = as_utc(cutoff) + timedelta(days=SUPPRESSION_HORIZON_DAYS)
    expires_at = max(horizon, datetime.now(UTC)) + timedelta(days=SUPPRESSION_EXPIRY_DAYS)
    suppressed_badges: list[str] = []
    skipped_planted: list[str] = []
    for badge_id, alerts in sorted(marked_by_badge.items()):
        if badge_id in planted_badges:
            skipped_planted.append(badge_id)
            continue
        badge_times = [
            as_utc(event.occurred_at) for event in occupants if event.badge_id == badge_id
        ]
        starts_at = min(badge_times)
        session.add(
            Suppression(
                badge_id=badge_id,
                door_id=None,
                zone=None,
                starts_at=starts_at,
                ends_at=horizon,
                expires_at=expires_at,
                created_by=ANALYST,
                note=(
                    "Time-limited suppression for a badge with no planted anomaly. "
                    f"Reason on the training alerts: {alerts[0].feedback_reason}."
                ),
            )
        )
        suppressed_badges.append(badge_id)
    session.flush()
    apply_suppressions(session)
    return {
        "marked_alerts": sum(marked_by_reason.values()),
        "marked_by_reason": marked_by_reason,
        "skipped_planted_alerts": skipped_planted_alerts,
        "skipped_mixed": skipped_mixed,
        "suppressed_badges": suppressed_badges,
        "skipped_badges_with_planted": skipped_planted,
        "suppression_ends_at": horizon.isoformat(),
        "suppression_expires_at": expires_at.isoformat(),
    }


def feedback_reason(alert: Alert, events: dict[int, Event]) -> str:
    """Pick a reason from the alert's own events. Planted labels are not read."""

    rows = [events[int(event_id)] for event_id in alert.event_ids or []]
    hours = [to_local(row.occurred_at).hour for row in rows]
    sensitivities = {row.zone_sensitivity for row in rows}
    night = any(hour < 6 or hour >= 20 for hour in hours)
    workshop = any(row.zone == "Workshop" or row.door_id == "HC-W1" for row in rows)
    if night and workshop and "high" not in sensitivities and "critical" not in sensitivities:
        return "maintenance"
    if night and sensitivities <= {"low"} and all(hour < 6 for hour in hours):
        return "known_shift_pattern"
    return "other"


def _residual_false_positives(session: Session, cutoff: datetime) -> list[dict]:
    """Unlabeled events still on an analyst-visible access alert after v2."""

    events = {event.id: event for event in session.scalars(select(Event))}
    visible = [alert for alert in _access_alerts(_alerts(session)) if not alert.suppressed]
    rows: list[dict] = []
    for event_id in sorted(access_flagged_ids(visible)):
        event = events.get(event_id)
        if event is None or event.planted_anomaly:
            continue
        moment = as_utc(event.occurred_at)
        rows.append(
            {
                "event_id": event.id,
                "badge_id": event.badge_id,
                "door_id": event.door_id,
                "local": to_local(event.occurred_at).strftime("%Y-%m-%d %H:%M"),
                "window": "holdout" if moment >= cutoff else "in_sample",
            }
        )
    return rows


def hidden_planted(session: Session) -> list[dict]:
    """Planted events that sit on a suppressed alert. Empty when the rule is safe."""

    events = {event.id: event for event in session.scalars(select(Event))}
    hidden: list[dict] = []
    for alert in session.scalars(select(Alert).where(Alert.suppressed.is_(True))):
        for event_id in alert.event_ids or []:
            event = events.get(int(event_id))
            if event is None or not event.planted_anomaly:
                continue
            hidden.append(
                {
                    "event_id": event.id,
                    "badge_id": event.badge_id,
                    "anomaly_type": event.anomaly_type,
                    "alert_id": alert.id,
                }
            )
    return hidden


def _capture(session: Session, metrics: dict) -> dict:
    cutoff = as_utc(metrics["holdout_start"])
    alerts = _access_alerts(_alerts(session))
    visible = [alert for alert in alerts if not alert.suppressed]
    return {
        "training_events": metrics["training_events"],
        "excluded_event_count": metrics["excluded_event_count"],
        "false_positive_rate_before_feedback": metrics["false_positive_rate_before_feedback"],
        "false_positive_rate_after_feedback": metrics["false_positive_rate_after_feedback"],
        "by_type": metrics["by_type"],
        "detector": _views(session, alerts, cutoff),
        "operational": _views(session, visible, cutoff),
    }


def _views(session: Session, alerts: list[Alert], cutoff: datetime) -> dict:
    events = list(session.scalars(select(Event)))
    flagged = access_flagged_ids(alerts)
    return {
        "in_sample": _with_count(
            metrics_for_window(events, flagged, start=None, end=cutoff),
            _count(alerts, None, cutoff),
            _non_planted(events, None, cutoff),
        ),
        "holdout": _with_count(
            metrics_for_window(events, flagged, start=cutoff, end=None),
            _count(alerts, cutoff, None),
            _non_planted(events, cutoff, None),
        ),
    }


def _with_count(window: dict, alert_count: int, non_planted_events: int) -> dict:
    scored = dict(window)
    scored["alert_count"] = alert_count
    scored["non_planted_events"] = non_planted_events
    return scored


def _non_planted(events: list[Event], start: datetime | None, end: datetime | None) -> int:
    return sum(
        1
        for event in events
        if not event.planted_anomaly and _in_window(event.occurred_at, start, end)
    )


def _count(alerts: list[Alert], start: datetime | None, end: datetime | None) -> int:
    return sum(1 for alert in alerts if _in_window(alert.occurred_at, start, end))


def _in_window(occurred: datetime, start: datetime | None, end: datetime | None) -> bool:
    moment = as_utc(occurred)
    if start is not None and moment < as_utc(start):
        return False
    return end is None or moment < as_utc(end)


def _alerts(session: Session) -> list[Alert]:
    return list(session.scalars(select(Alert)))


def _access_alerts(alerts: list[Alert]) -> list[Alert]:
    chosen: list[Alert] = []
    for alert in alerts:
        detectors = set(alert.detectors or [])
        if detectors and detectors <= PATROL_DETECTORS:
            continue
        chosen.append(alert)
    return chosen


def _model_only(session: Session, flagged: set[int]) -> list[dict]:
    """Scores for planted types the rules do not name, from the model on disk."""

    occupants = model_events(
        list(session.scalars(select(Event).order_by(Event.occurred_at, Event.id)))
    )
    bundle = load_bundle()
    if bundle is None or not occupants:
        return []
    scored = score_events(bundle, events_frame(occupants))
    rows: list[dict] = []
    for event in occupants:
        if event.anomaly_type not in {"odd_hour", "weekend_access"}:
            continue
        row = scored.loc[event.id]
        rows.append(
            {
                "badge_id": event.badge_id,
                "anomaly_type": event.anomaly_type,
                "occurred_at": as_utc(event.occurred_at).isoformat(),
                "local": to_local(event.occurred_at).strftime("%Y-%m-%d %H:%M"),
                "door_id": event.door_id,
                "score": round(float(row["score"]), 4),
                "decision": round(float(row["decision"]), 4),
                "flagged": event.id in flagged,
            }
        )
    return rows


def render(report: dict) -> str:
    """Plain-text v1 versus v2 tables."""

    lines = [
        f"events={report['event_count']} occupant_badges={report['badge_count']} "
        f"planted={report['planted_events']} window_start={report['window_start']} "
        f"holdout_start={report['holdout_start']}",
        f"feedback marked={report['feedback']['marked_alerts']} "
        f"reasons={report['feedback']['marked_by_reason']} "
        f"suppressed_badges={report['feedback']['suppressed_badges']} "
        f"skipped_planted={report['feedback']['skipped_badges_with_planted']} "
        f"skipped_planted_alerts={report['feedback']['skipped_planted_alerts']} "
        f"skipped_mixed={report['feedback']['skipped_mixed']}",
        f"suppression_ends_at={report['feedback']['suppression_ends_at']} "
        f"expires_at={report['feedback']['suppression_expires_at']}",
        f"hidden_planted={report['hidden_planted']}",
        "",
        "Detector metrics count suppressed alerts. Operational metrics hide them.",
        "",
    ]
    for name in ("v1", "v2"):
        block = report[name]
        lines.append(
            f"{name} training_events={block['training_events']} "
            f"excluded={block['excluded_event_count']} "
            f"holdout_fpr_before_exclusion={block['false_positive_rate_before_feedback']} "
            f"holdout_fpr_after_exclusion={block['false_positive_rate_after_feedback']}"
        )
        for view in ("detector", "operational"):
            lines.append(f"  {view}")
            lines.extend(_table(block[view]))
        lines.append("  by_type " + _types(block["by_type"]))
        lines.append("")
    if report.get("residual_false_positives"):
        lines.append("v2 operational false positives still visible:")
        for row in report["residual_false_positives"]:
            lines.append(
                f"  {row['window']} {row['badge_id']} {row['local']} {row['door_id']} "
                f"events={row['event_id']}"
            )
        lines.append("")
    if report["v1"].get("model_only"):
        lines.append("v1 model-only planted scores:")
        for row in report["v1"]["model_only"]:
            lines.append(
                f"  {row['anomaly_type']} {row['badge_id']} {row['local']} {row['door_id']} "
                f"score={row['score']} decision={row['decision']} flagged={row['flagged']}"
            )
    return "\n".join(lines)


def _table(view: dict) -> list[str]:
    lines = ["    window precision recall f1 fpr tp fp fn planted flagged alerts negatives"]
    for name in ("in_sample", "holdout"):
        row = view[name]
        lines.append(
            "    "
            f"{name} {row['precision']} {row['recall']} {row['f1']} "
            f"{row['false_positive_rate']} {row['true_positives']} {row['false_positives']} "
            f"{row['false_negatives']} {row['planted_events']} {row['flagged_events']} "
            f"{row['alert_count']} {row['non_planted_events']}"
        )
    return lines


def _types(by_type: dict) -> str:
    parts = []
    for name in sorted(by_type):
        row = by_type[name]
        parts.append(f"{name} {row['detected']}/{row['planted']}={row['recall']}")
    return ", ".join(parts)


def main() -> None:
    """Evaluate seed 42 on a throwaway SQLite database."""

    directory = Path(tempfile.mkdtemp(prefix="detector-eval-"))
    os.environ["DATABASE_URL"] = "sqlite+pysqlite:///" + (directory / "evaluate.db").as_posix()
    os.environ["MODEL_PATH"] = str(directory / "model.joblib")
    os.environ["SEED_ON_STARTUP"] = "false"
    from detector.config import get_settings

    get_settings.cache_clear()
    import detector.models  # noqa: F401

    reset_engine()
    Base.metadata.create_all(bind=get_engine())
    frame = generate_events(42)
    with session_scope() as session:
        insert_frame(session, frame, source="seed")
        report = run_feedback_evaluation(session)
    print(render(report))
    sample = report.get("sample_alert")
    if sample is not None:
        print("\nsample_alert")
        for key, value in sample.items():
            print(f"  {key}: {value}")
    print(f"\ndatabase={directory / 'evaluate.db'}")


def _sample_alert(session: Session) -> dict | None:
    alerts = [
        alert
        for alert in session.scalars(select(Alert))
        if alert.badge_id == "EMP-001" and alert.door_id == "HC-C1"
    ]
    if not alerts:
        return None
    alert = min(alerts, key=lambda row: as_utc(row.occurred_at))
    return {
        "id": alert.id,
        "badge_id": alert.badge_id,
        "zone": alert.zone,
        "door_id": alert.door_id,
        "zone_sensitivity": alert.zone_sensitivity,
        "severity": alert.severity,
        "score": alert.score,
        "reasons": list(alert.reasons),
        "detectors": list(alert.detectors),
        "event_ids": [int(event_id) for event_id in alert.event_ids or []],
        "occurred_at": as_utc(alert.occurred_at).isoformat(),
        "status": alert.status,
        "note": alert.note,
        "feedback_reason": alert.feedback_reason,
        "suppressed": alert.suppressed,
    }


if __name__ == "__main__":
    main()
