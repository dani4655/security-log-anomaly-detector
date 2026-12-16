"""A repeated daytime door stays ok. A new night gate flips the status to drift."""

import io

from sqlalchemy import func, select

from detector.db import get_session_factory
from detector.models import DriftCheck
from detector.services.drift import DRIFT_FEATURES
from detector.synthetic import generate_events


def _swipe(badge_id: str, occurred_at: str, door_id: str, zone: str, sensitivity: str) -> dict:
    return {
        "badge_id": badge_id,
        "person_type": "employee",
        "door_id": door_id,
        "zone": zone,
        "zone_sensitivity": sensitivity,
        "occurred_at": occurred_at,
        "result": "granted",
    }


def _check_count() -> int:
    session = get_session_factory()()
    try:
        return int(session.scalar(select(func.count()).select_from(DriftCheck)) or 0)
    finally:
        session.close()


def test_new_gate_and_night_shift_flips_drift(client, auth_headers):
    assert client.get("/model/drift").status_code == 401
    assert client.get("/model/drift", headers=auth_headers).status_code == 404

    day_badges = [f"EMP-{300 + index}" for index in range(8)]
    baseline = []
    for day in range(5, 19):
        clock = "15:02:00" if day == 18 else "15:00:00"
        for badge_id in day_badges:
            baseline.append(
                _swipe(badge_id, f"2026-01-{day:02d}T{clock}Z", "HC-N1", "Office North", "low")
            )
    stored = client.post("/events", json=baseline, headers=auth_headers)
    assert stored.status_code == 201
    assert stored.json()["inserted"] == 112

    trained = client.post("/model/train", headers=auth_headers)
    assert trained.status_code == 200, trained.text

    before = client.get("/model/drift", headers=auth_headers)
    assert before.status_code == 200, before.text
    calm = before.json()
    assert calm["status"] == "ok", calm
    assert calm["thresholds"] == {"warn": 0.1, "drift": 0.25}
    assert calm["reference"]["samples"] == 56
    assert calm["recent"]["samples"] == 56
    assert calm["model_version_id"] == 1
    by_name = {row["feature"]: row for row in calm["features"]}
    assert tuple(by_name) == DRIFT_FEATURES
    for feature in DRIFT_FEATURES:
        assert by_name[feature]["psi"] is not None
        assert by_name[feature]["status"] == "ok", by_name[feature]
        assert by_name[feature]["psi"] < 0.1
    assert "0.1" in calm["note"]
    assert "0.25" in calm["note"]
    assert _check_count() == len(DRIFT_FEATURES)
    client.get("/metrics")
    assert _check_count() == len(DRIFT_FEATURES)

    shift = []
    for day in range(19, 26):
        for index in range(8):
            for minute in (10, 12, 14, 16):
                shift.append(
                    _swipe(
                        f"EMP-{400 + index}",
                        f"2026-01-{day:02d}T08:{minute:02d}:00Z",
                        "GA-LOBBY",
                        "LOBBY",
                        "low",
                    )
                )
    shifted = client.post("/events", json=shift, headers=auth_headers)
    assert shifted.status_code == 201
    assert shifted.json()["inserted"] == 224

    after = client.get("/model/drift", headers=auth_headers)
    assert after.status_code == 200, after.text
    moved = after.json()
    assert moved["status"] == "drift", moved
    assert moved["reference"]["samples"] == 56
    assert moved["recent"]["samples"] == 280
    moved_by_name = {row["feature"]: row for row in moved["features"]}
    for feature in ("hour_of_day", "door_frequency", "zone_frequency"):
        assert moved_by_name[feature]["status"] == "drift", moved_by_name[feature]
        assert moved_by_name[feature]["psi"] >= 0.25
    assert _check_count() == len(DRIFT_FEATURES) * 2

    scraped = client.get("/metrics").text
    assert 'detector_feature_psi{feature="door_frequency"}' in scraped
    assert 'detector_feature_psi{feature="hour_of_day"}' in scraped
    assert client.get("/model/metrics", headers=auth_headers).status_code == 200
    assert _check_count() == len(DRIFT_FEATURES) * 2


def test_unshifted_seed_baseline_is_not_drift(client, auth_headers):
    frame = generate_events(42)
    buffer = io.StringIO()
    frame.to_csv(buffer, index=False)
    uploaded = client.post(
        "/events/upload",
        files={"file": ("logs.csv", buffer.getvalue(), "text/csv")},
        headers=auth_headers,
    )
    assert uploaded.status_code == 201, uploaded.text
    trained = client.post("/model/train", headers=auth_headers)
    assert trained.status_code == 200, trained.text

    drift = client.get("/model/drift", headers=auth_headers)
    assert drift.status_code == 200, drift.text
    body = drift.json()
    assert body["status"] == "ok", body
    assert tuple(row["feature"] for row in body["features"]) == DRIFT_FEATURES
    for row in body["features"]:
        assert row["psi"] is not None, row
        assert row["status"] == "ok", row
        assert row["psi"] < 0.1
