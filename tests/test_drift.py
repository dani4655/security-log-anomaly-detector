"""Drift API: a shifted synthetic pattern moves PSI to drift, and /metrics names it."""

import pytest
from sqlalchemy import select

from detector.db import session_scope
from detector.models import DriftCheck
from detector.services.kafka_metrics import bump


def _event(**overrides) -> dict:
    body = {
        "badge_id": "EMP-100",
        "person_type": "employee",
        "door_id": "HC-N1",
        "zone": "Office North",
        "zone_sensitivity": "low",
        "occurred_at": "2026-01-06T15:00:00Z",
        "result": "granted",
    }
    body.update(overrides)
    return body


def _office_days() -> list[dict]:
    """One daytime Office North swipe per badge per day, 6 January through 19 January."""

    events = []
    for day in range(6, 20):
        for badge in range(1, 9):
            events.append(
                _event(
                    badge_id=f"EMP-{day:02d}{badge:02d}",
                    occurred_at=f"2026-01-{day:02d}T15:00:00Z",
                )
            )
    return events


def _night_gate() -> list[dict]:
    """02:00 local cluster at a door the office days never used."""

    events = []
    for badge in range(1, 9):
        for minute in range(10):
            events.append(
                _event(
                    badge_id=f"SHF-{badge:02d}",
                    door_id="HC-C1",
                    zone="Isolation Suite",
                    zone_sensitivity="critical",
                    occurred_at=f"2026-01-20T08:{minute:02d}:00Z",
                )
            )
    return events


def _by_name(payload: dict) -> dict[str, dict]:
    return {feature["feature"]: feature for feature in payload["features"]}


def _sample(body: str, prefix: str) -> float:
    for line in body.splitlines():
        if line.startswith(prefix):
            return float(line.rsplit(" ", 1)[-1])
    raise AssertionError(prefix)


def _sample_optional(body: str, prefix: str) -> float:
    try:
        return _sample(body, prefix)
    except AssertionError:
        return 0.0


def test_shifted_pattern_flips_drift_and_metrics_names(client, auth_headers):
    assert client.get("/model/drift", headers=auth_headers).status_code == 404
    assert client.get("/model/drift").status_code == 401
    opening = client.get("/metrics")
    assert opening.status_code == 200
    events_before = _sample_optional(opening.text, 'detector_events_ingested_total{source="api"}')

    created = client.post("/events", json=_office_days(), headers=auth_headers)
    assert created.status_code == 201
    assert created.json()["inserted"] == 112

    trained = client.post("/model/train", headers=auth_headers)
    assert trained.status_code == 200
    assert "kafka_consumed" in trained.json()

    before = client.get("/model/drift", headers=auth_headers)
    assert before.status_code == 200
    before_body = before.json()
    assert before_body["thresholds"] == {"ok_below": 0.1, "drift_at": 0.25}
    assert before_body["min_samples"] == 30
    assert before_body["reference_samples"] >= 30
    assert before_body["recent_samples"] >= 30
    assert before_body["reliable"] is True
    before_features = _by_name(before_body)
    assert before_features["hour_of_day"]["status"] == "ok"
    assert before_features["hour_of_day"]["psi"] == 0.0
    assert before_features["door_frequency"]["status"] == "ok"
    assert before_features["door_frequency"]["psi"] == 0.0
    assert before_features["zone_frequency"]["status"] == "ok"

    shifted = client.post("/events", json=_night_gate(), headers=auth_headers)
    assert shifted.status_code == 201
    assert shifted.json()["alerts_created"] >= 1

    after = client.get("/model/drift", headers=auth_headers)
    assert after.status_code == 200
    after_body = after.json()
    after_features = _by_name(after_body)
    assert after_body["status"] == "drift"
    for name in (
        "hour_of_day",
        "door_frequency",
        "zone_frequency",
        "events_per_badge_per_hour",
    ):
        assert after_features[name]["status"] == "drift", name
        assert after_features[name]["psi"] >= 0.25
    assert after_features["anomaly_score"]["psi"] is not None
    assert after_features["anomaly_score"]["status"] in {"ok", "warn", "drift"}
    assert after_body["recent_samples"] > before_body["recent_samples"]

    metrics = client.get("/model/metrics", headers=auth_headers)
    assert metrics.status_code == 200
    assert metrics.json()["kafka_dlq"] == 0
    assert metrics.json()["kafka_consumer_lag"] is None

    with session_scope() as session:
        bump(session, consumed=3, deduped=1, dlq=2, lag=17)
        rows = list(session.scalars(select(DriftCheck).order_by(DriftCheck.id)))
        stored = [(row.feature, row.status) for row in rows]
    assert len(stored) == 10
    door_rows = [status for feature, status in stored if feature == "door_frequency"]
    assert door_rows == ["ok", "drift"]

    body = client.get("/metrics").text
    for name in (
        "detector_http_requests_total",
        "detector_http_request_duration_seconds",
        "detector_events_ingested_total",
        "detector_alerts_raised_total",
        "detector_kafka_consumed",
        "detector_kafka_deduped",
        "detector_kafka_dlq",
        "detector_kafka_consumer_lag",
        "detector_scoring_latency_seconds",
        "detector_feature_psi",
        "detector_drift_reference_samples",
        "detector_drift_recent_samples",
        "detector_active_model_version",
        "detector_active_model_info",
    ):
        assert name in body
    assert _sample(body, "detector_kafka_consumed ") == 3
    assert _sample(body, "detector_kafka_deduped ") == 1
    assert _sample(body, "detector_kafka_dlq ") == 2
    assert _sample(body, "detector_kafka_consumer_lag ") == 17
    assert _sample(body, 'detector_events_ingested_total{source="api"}') - events_before == 192
    assert _sample(body, "detector_scoring_latency_seconds_count") > 0
    assert _sample(body, "detector_active_model_version ") == 1
    door_psi = after_features["door_frequency"]["psi"]
    gauge = _sample(body, 'detector_feature_psi{feature="door_frequency"}')
    assert gauge == pytest.approx(door_psi)
    assert 'alert_type="off_hours_sensitive"' in body
    assert 'severity="critical"' in body
    request_lines = [
        line for line in body.splitlines() if line.startswith("detector_http_requests_total{")
    ]
    assert request_lines
    assert all('route="/metrics"' not in line for line in request_lines)
