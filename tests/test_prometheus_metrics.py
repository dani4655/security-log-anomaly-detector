"""GET /metrics exposes the process and database-backed series."""

import re

from detector.db import session_scope
from detector.services.kafka_metrics import bump


def _value(body: str, name: str, labels: dict[str, str] | None = None) -> float:
    found: list[float] = []
    for line in body.splitlines():
        if not line or line.startswith("#"):
            continue
        head, value = line.rsplit(" ", 1)
        metric, _, raw_labels = head.partition("{")
        if metric != name:
            continue
        parsed = dict(re.findall(r'([A-Za-z_][A-Za-z0-9_]*)="([^"]*)"', raw_labels))
        if labels is None:
            if parsed:
                continue
        elif any(parsed.get(key) != expected for key, expected in labels.items()):
            continue
        found.append(float(value))
    assert found, f"{name} {labels} missing from {body}"
    return found[-1]


def test_metrics_are_public_and_name_the_series(client, auth_headers):
    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
    body = response.text
    for name in (
        "detector_http_requests_total",
        "detector_http_request_duration_seconds",
        "detector_scoring_duration_seconds",
        "detector_kafka_consumed",
        "detector_kafka_deduped",
        "detector_kafka_dlq",
        "detector_kafka_consumer_lag",
        "detector_active_model_version",
        "detector_feature_psi",
        "detector_drift_reference_samples",
        "detector_drift_recent_samples",
    ):
        assert name in body
    assert _value(body, "detector_active_model_version") == 0
    assert _value(body, "detector_feature_psi", {"feature": "hour_of_day"}) == 0
    assert _value(body, "detector_kafka_consumer_lag") == 0

    with session_scope() as session:
        bump(session, consumed=4, deduped=2, dlq=1, lag=9)
    refreshed = client.get("/metrics").text
    assert _value(refreshed, "detector_kafka_consumed") == 4
    assert _value(refreshed, "detector_kafka_deduped") == 2
    assert _value(refreshed, "detector_kafka_dlq") == 1
    assert _value(refreshed, "detector_kafka_consumer_lag") == 9

    before_events = (
        _value(refreshed, "detector_events_ingested_total", {"source": "api"})
        if ('detector_events_ingested_total{source="api"}' in refreshed)
        else 0.0
    )
    before_alerts = 0.0
    if "detector_alerts_raised_total{" in refreshed:
        try:
            before_alerts = _value(
                refreshed,
                "detector_alerts_raised_total",
                {"type": "off_hours_sensitive", "severity": "critical"},
            )
        except AssertionError:
            before_alerts = 0.0
    before_scoring = _value(refreshed, "detector_scoring_duration_seconds_count")

    created = client.post(
        "/events",
        json={
            "badge_id": "EMP-140",
            "person_type": "employee",
            "door_id": "HC-C1",
            "zone": "Isolation Suite",
            "zone_sensitivity": "critical",
            "occurred_at": "2026-01-21T08:14:00Z",
            "result": "granted",
        },
        headers=auth_headers,
    )
    assert created.status_code == 201
    assert created.json()["alerts_created"] == 1
    client.get("/alerts/1", headers=auth_headers)
    client.get("/missing-route")

    after = client.get("/metrics").text
    assert _value(after, "detector_events_ingested_total", {"source": "api"}) == before_events + 1
    assert (
        _value(
            after,
            "detector_alerts_raised_total",
            {"type": "off_hours_sensitive", "severity": "critical"},
        )
        == before_alerts + 1
    )
    assert _value(after, "detector_scoring_duration_seconds_count") == before_scoring + 1
    assert 'path="/alerts/{alert_id}"' in after
    assert 'path="unmatched"' in after
    assert client.get("/model/metrics", headers=auth_headers).status_code == 404
