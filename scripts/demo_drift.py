#!/usr/bin/env python3
"""Print PSI before and after a shifted synthetic pattern.

The baseline is the same office-hour mix every day on Glassmere Campus.
Badges do not carry history across days. After the model is fit, a new
cluster is inserted at GA-DATA_HALL at 02:00 America/Chicago. That reader
is in the catalog and is absent from the baseline. Nothing is deployed.

Example:
    python scripts/demo_drift.py
"""

from __future__ import annotations

import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        os.environ["DATABASE_URL"] = "sqlite+pysqlite:///" + (root / "demo.db").as_posix()
        os.environ["API_KEY"] = "demo-api-key"
        os.environ["SEED_ON_STARTUP"] = "false"
        os.environ["MODEL_PATH"] = str(root / "model.joblib")
        before, after = _run()
    print("=== before ===")
    print(_format(before))
    print("=== after ===")
    print(_format(after))
    if before["status"] == "drift":
        raise SystemExit("baseline was already drift")
    if not any(feature["status"] == "drift" for feature in after["features"]):
        raise SystemExit("shifted pattern did not reach drift")


def _run() -> tuple[dict, dict]:
    from detector.config import get_settings
    from detector.db import Base, get_engine, reset_engine, session_scope
    from detector.services.drift import measure_drift
    from detector.services.ingest import insert_events
    from detector.services.training import run_training

    get_settings.cache_clear()
    reset_engine()
    Base.metadata.create_all(bind=get_engine())
    with session_scope() as session:
        insert_events(session, _baseline(), source="api")
        run_training(session)
        before = measure_drift(session, persist=True)
        insert_events(session, _shifted(), source="api")
        after = measure_drift(session, persist=True)
    reset_engine()
    get_settings.cache_clear()
    if before is None or after is None:
        raise SystemExit("drift report missing")
    return before, after


def _baseline() -> list:
    from detector.schemas import EventCreate

    doors = [
        ("HC-N1", "Office North", "low"),
        ("HC-N1", "Office North", "low"),
        ("HC-N1", "Office North", "low"),
        ("HC-S1", "Office South", "low"),
        ("HC-S1", "Office South", "low"),
        ("HC-S1", "Office South", "low"),
        ("HC-A1", "Atrium", "low"),
        ("HC-A1", "Atrium", "low"),
    ]
    hours = (8, 9, 10, 14, 16)
    events: list[EventCreate] = []
    day = datetime(2026, 1, 5, tzinfo=UTC)
    while day.date() <= datetime(2026, 1, 20, tzinfo=UTC).date():
        for hour in hours:
            for index, (door_id, zone, sensitivity) in enumerate(doors, start=1):
                events.append(
                    EventCreate(
                        badge_id=f"D{day.day:02d}-{index:02d}",
                        person_type="employee",
                        door_id=door_id,
                        zone=zone,
                        zone_sensitivity=sensitivity,  # type: ignore[arg-type]
                        occurred_at=_local(day.year, day.month, day.day, hour, 0),
                        result="granted",
                    )
                )
        day += timedelta(days=1)
    return events


def _shifted() -> list:
    from detector.schemas import EventCreate

    events: list[EventCreate] = []
    for badge in range(1, 9):
        for minute in range(20):
            events.append(
                EventCreate(
                    badge_id=f"N21-{badge:02d}",
                    person_type="employee",
                    door_id="GA-DATA_HALL",
                    zone="DATA_HALL",
                    zone_sensitivity="critical",
                    occurred_at=_local(2026, 1, 21, 2, minute),
                    result="granted",
                )
            )
    return events


def _local(year: int, month: int, day: int, hour: int, minute: int) -> datetime:
    from detector.site import make_local

    return make_local(year, month, day, hour, minute)


def _format(report: dict) -> str:
    lines = [
        f"overall_status={report['status']}",
        f"reliable={str(report['reliable']).lower()}",
        f"model_version_id={report['model_version_id']}",
        f"reference_samples={report['reference_samples']}",
        f"recent_samples={report['recent_samples']}",
        f"window_start={_iso(report['window_start'])}",
        f"window_end={_iso(report['window_end'])}",
        f"recent_start={_iso(report['recent_start'])}",
        f"recent_end={_iso(report['recent_end'])}",
        f"min_samples={report['min_samples']}",
        f"ok_below={report['thresholds']['ok_below']}",
        f"drift_at={report['thresholds']['drift_at']}",
    ]
    for feature in report["features"]:
        psi = feature["psi"]
        rendered = "none" if psi is None else f"{psi:.4f}"
        lines.append(
            f"{feature['feature']} psi={rendered} status={feature['status']} "
            f"reliable={str(feature['reliable']).lower()}"
        )
    return "\n".join(lines)


def _iso(value: datetime | None) -> str:
    if value is None:
        return "none"
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


if __name__ == "__main__":
    main()
