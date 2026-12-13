"""The feedback evaluation marks benign training alerts and does not hide attacks."""

from datetime import date, timedelta

import pandas as pd

from detector.config import get_settings
from detector.db import Base, get_engine, reset_engine, session_scope
from detector.evaluate import run_feedback_evaluation
from detector.services.ingest import insert_frame
from detector.site import DOORS, make_local


def test_feedback_evaluation_on_a_small_log(tmp_path, monkeypatch):
    database = tmp_path / "evaluate.db"
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///" + database.as_posix())
    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "model.joblib"))
    monkeypatch.setenv("SEED_ON_STARTUP", "false")
    get_settings.cache_clear()
    reset_engine()
    import detector.models  # noqa: F401

    Base.metadata.create_all(bind=get_engine())
    with session_scope() as session:
        insert_frame(session, _small_log(), source="seed")
        report = run_feedback_evaluation(session)
    reset_engine()
    get_settings.cache_clear()

    v1_holdout = report["v1"]["operational"]["holdout"]
    v1_in_sample = report["v1"]["operational"]["in_sample"]
    v2_holdout = report["v2"]["operational"]["holdout"]
    assert v1_in_sample["planted_events"] > 0
    assert v1_holdout["planted_events"] > 0
    assert v1_holdout["false_positives"] > 0
    assert v1_holdout["alert_count"] > v2_holdout["alert_count"]
    assert v2_holdout["false_positives"] < v1_holdout["false_positives"]
    assert v2_holdout["true_positives"] == v1_holdout["true_positives"]
    assert report["hidden_planted"] == []
    assert "EMP-190" in report["feedback"]["suppressed_badges"]
    assert "EMP-101" not in report["feedback"]["suppressed_badges"]
    assert report["feedback"]["marked_alerts"] > 0
    assert report["v2"]["excluded_event_count"] > 0


def _small_log() -> pd.DataFrame:
    """Enough daytime swipes to train, with attacks and one benign night badge."""

    rows: list[dict] = []
    opening = date(2026, 1, 5)
    days = [opening + timedelta(days=offset) for offset in range(19)]
    weekdays = [day for day in days if day.weekday() < 5]
    office = DOORS["HC-N1"]
    for number in range(100, 108):
        badge_id = f"EMP-{number:03d}"
        for day in weekdays:
            for hour, minute in ((9, 5), (16, 40)):
                rows.append(
                    _row(badge_id, office, make_local(day.year, day.month, day.day, hour, minute))
                )
    hall = DOORS["HC-H1"]
    rows.append(
        _row("EMP-101", hall, make_local(2026, 1, 6, 2, 10), planted=True, anomaly_type="off_hours")
    )
    rows.append(
        _row(
            "EMP-101",
            hall,
            make_local(2026, 1, 21, 2, 10),
            planted=True,
            anomaly_type="off_hours",
        )
    )
    for day_number in (7, 8, 9, 20, 21, 22):
        rows.append(_row("EMP-190", hall, make_local(2026, 1, day_number, 2, 30)))
    frame = pd.DataFrame(rows)
    frame["occurred_at"] = pd.to_datetime(frame["occurred_at"], utc=True)
    return frame.sort_values(["occurred_at", "badge_id", "door_id"], kind="mergesort")


def _row(badge_id: str, door, when, *, planted: bool = False, anomaly_type: str | None = None):
    return {
        "badge_id": badge_id,
        "person_type": "employee",
        "door_id": door.door_id,
        "zone": door.zone,
        "zone_sensitivity": door.zone_sensitivity,
        "occurred_at": when,
        "result": "granted",
        "planted_anomaly": planted,
        "anomaly_type": anomaly_type,
    }
