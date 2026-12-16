#!/usr/bin/env python3
"""Measure PSI before and after a synthetic night shift.

The first section is the seed-42 demo. Badges EMP-901 through EMP-908 then
swipe GA-LOBBY four times at 02:10-02:16 America/Chicago on each of the seven
local days after the log's last swipe. Those rows are not in the generator
and are not marked planted_anomaly. The model is the one fit before they exist.

The repeated-week sections are eight badges at Office North (HC-N1) at 09:00
America/Chicago for 5-18 January 2026, then eight other badges at GA-LOBBY at
02:10-02:16 on 19-25 January. Anomaly-score PSI uses grants to the zone in the
previous 7 days, not the lifetime count the alert text uses. Nothing in this
run is deployed.

    python scripts/measure_drift.py
"""

from __future__ import annotations

import os
import tempfile
from datetime import timedelta
from pathlib import Path

from detector.config import get_settings
from detector.db import Base, get_engine, reset_engine, session_scope
from detector.schemas import EventCreate
from detector.seed import ensure_demo_data
from detector.services.drift import compute_drift
from detector.services.ingest import insert_events
from detector.services.training import run_training
from detector.site import DOORS, make_local, to_local


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="drift-measure-") as directory:
        root = Path(directory)
        os.environ["DATABASE_URL"] = "sqlite+pysqlite:///" + (root / "measure.db").as_posix()
        os.environ["MODEL_PATH"] = str(root / "isolation_forest.joblib")
        os.environ["SEED_ON_STARTUP"] = "false"
        os.environ["API_KEY"] = "demo-api-key"
        get_settings.cache_clear()
        reset_engine()
        Base.metadata.create_all(bind=get_engine())
        with session_scope() as session:
            ensure_demo_data(session)
            before = compute_drift(session, persist=False)
            if before is None:
                raise SystemExit("seed did not train a model")
            _report("before", before)
            inserted = insert_events(session, _shift_events(session), source="api")
            session.flush()
            after = compute_drift(session, persist=False)
            if after is None:
                raise SystemExit("model disappeared after the shift")
            print(f"shift_events_inserted={len(inserted)}")
            _report("after", after)
        _measure_repeated_week(root)
        reset_engine()
        get_settings.cache_clear()


def _measure_repeated_week(root: Path) -> None:
    """Same windows as the API test: a repeated daytime door, then a night gate."""

    os.environ["DATABASE_URL"] = "sqlite+pysqlite:///" + (root / "repeated.db").as_posix()
    os.environ["MODEL_PATH"] = str(root / "repeated.joblib")
    get_settings.cache_clear()
    reset_engine()
    Base.metadata.create_all(bind=get_engine())
    with session_scope() as session:
        insert_events(session, _repeated_baseline(), source="api")
        run_training(session)
        before = compute_drift(session, persist=False)
        if before is None:
            raise SystemExit("repeated week did not train")
        _report("repeated_week_before", before)
        inserted = insert_events(session, _repeated_shift(), source="api")
        session.flush()
        after = compute_drift(session, persist=False)
        if after is None:
            raise SystemExit("repeated week lost its model")
        print(f"repeated_week_shift_events_inserted={len(inserted)}")
        _report("repeated_week_after", after)


def _repeated_baseline() -> list[EventCreate]:
    door = DOORS["HC-N1"]
    events: list[EventCreate] = []
    for day in range(5, 19):
        minute = 2 if day == 18 else 0
        occurred_at = make_local(2026, 1, day, 9, minute)
        for index in range(8):
            events.append(_granted(f"EMP-{300 + index}", occurred_at, door))
    return events


def _repeated_shift() -> list[EventCreate]:
    door = DOORS["GA-LOBBY"]
    events: list[EventCreate] = []
    for day in range(19, 26):
        for index in range(8):
            for minute in (10, 12, 14, 16):
                events.append(
                    _granted(f"EMP-{400 + index}", make_local(2026, 1, day, 2, minute), door)
                )
    return events


def _granted(badge_id: str, occurred_at, door) -> EventCreate:
    return EventCreate(
        badge_id=badge_id,
        person_type="employee",
        door_id=door.door_id,
        zone=door.zone,
        zone_sensitivity=door.zone_sensitivity,  # type: ignore[arg-type]
        occurred_at=occurred_at,
        result="granted",
    )


def _shift_events(session) -> list[EventCreate]:
    from sqlalchemy import select

    from detector.models import Event

    latest = max(to_local(event.occurred_at) for event in session.scalars(select(Event)))
    door = DOORS["GA-LOBBY"]
    events: list[EventCreate] = []
    for offset in range(1, 8):
        day = latest.date() + timedelta(days=offset)
        for badge_number in range(901, 909):
            for minute in (10, 12, 14, 16):
                events.append(
                    _granted(
                        f"EMP-{badge_number}",
                        make_local(day.year, day.month, day.day, 2, minute),
                        door,
                    )
                )
    return events


def _report(title: str, payload: dict) -> None:
    reference = payload["reference"]
    recent = payload["recent"]
    print(f"section={title}")
    print(f"status={payload['status']}")
    print(f"model_version_id={payload['model_version_id']}")
    print(
        "reference_samples="
        f"{reference['samples']} reference_start={_iso(reference['start'])} "
        f"reference_end={_iso(reference['end'])}"
    )
    print(
        "recent_samples="
        f"{recent['samples']} recent_start={_iso(recent['start'])} "
        f"recent_end={_iso(recent['end'])}"
    )
    print("feature\tpsi\tstatus\treference_samples\trecent_samples")
    for feature in payload["features"]:
        psi = "null" if feature["psi"] is None else f"{feature['psi']:.6f}"
        print(
            f"{feature['feature']}\t{psi}\t{feature['status']}\t"
            f"{feature['reference_samples']}\t{feature['recent_samples']}"
        )
    print()


def _iso(value: object) -> str:
    if value is None:
        return ""
    return value.isoformat()  # type: ignore[union-attr]


if __name__ == "__main__":
    main()
