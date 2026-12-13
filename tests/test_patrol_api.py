"""Patrol HTTP API, including filters and a check that patrol alerts stay out of metrics."""

import io

from sqlalchemy import select

from detector.db import session_scope
from detector.models import Alert, Event
from detector.patrol_synthetic import install_patrol_demo
from detector.services.metrics import access_flagged_ids
from detector.synthetic import EXPECTED_COUNTS, generate_events


def _install() -> None:
    with session_scope() as session:
        assert install_patrol_demo(session)


def test_routes_require_a_key_and_reject_a_bad_door(client, auth_headers):
    assert client.get("/patrols/routes").status_code == 401
    created = client.post(
        "/patrols/routes",
        json={
            "name": "Lobby loop",
            "expected_interval_minutes": 60,
            "door_ids": ["HC-A1", "HC-A2", "HC-N1"],
        },
        headers=auth_headers,
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["name"] == "Lobby loop"
    assert [stop["zone"] for stop in body["stops"]] == ["Atrium", "Cafe", "Office North"]
    listed = client.get("/patrols/routes", headers=auth_headers)
    assert listed.status_code == 200
    assert any(route["name"] == "Lobby loop" for route in listed.json())

    duplicate = client.post(
        "/patrols/routes",
        json={
            "name": "Lobby loop",
            "expected_interval_minutes": 60,
            "door_ids": ["HC-A1", "HC-N1"],
        },
        headers=auth_headers,
    )
    assert duplicate.status_code == 409
    unknown = client.post(
        "/patrols/routes",
        json={
            "name": "Missing door",
            "expected_interval_minutes": 60,
            "door_ids": ["HC-A1", "HC-NOPE"],
        },
        headers=auth_headers,
    )
    assert unknown.status_code == 422
    repeated = client.post(
        "/patrols/routes",
        json={
            "name": "Repeated",
            "expected_interval_minutes": 60,
            "door_ids": ["HC-A1", "HC-A1"],
        },
        headers=auth_headers,
    )
    assert repeated.status_code == 422


def test_shift_filters_detail_and_summary(client, auth_headers):
    _install()
    assert client.get("/patrols/shifts").status_code == 401
    listed = client.get("/patrols/shifts", params={"guard": "GRD-001"}, headers=auth_headers)
    assert listed.status_code == 200
    page = listed.json()
    assert page["total"] == 3
    assert all(item["score"] == 100.0 for item in page["items"])
    assert all(item["coverage_pct"] == 100.0 for item in page["items"])

    quiet = client.get(
        "/patrols/shifts",
        params={"max_score": 0, "date": "2026-01-06"},
        headers=auth_headers,
    )
    assert quiet.json()["total"] == 1
    assert quiet.json()["items"][0]["badge_id"] == "GRD-006"

    high = client.get("/patrols/shifts", params={"min_score": 99}, headers=auth_headers)
    assert high.json()["total"] == 3
    bad_range = client.get(
        "/patrols/shifts",
        params={"min_score": 80, "max_score": 10},
        headers=auth_headers,
    )
    assert bad_range.status_code == 422

    shift_id = quiet.json()["items"][0]["id"]
    detail = client.get(f"/patrols/shifts/{shift_id}", headers=auth_headers)
    assert detail.status_code == 200
    payload = detail.json()
    assert payload["score"] == 0.0
    assert payload["timeline"] == []
    assert payload["findings"]
    assert "not patrolled" in payload["findings"][0]
    assert payload["alerts"][0]["detectors"] == ["no_patrol_in_shift"]
    assert payload["alerts"][0]["reasons"]
    assert payload["alerts"][0]["severity"] == "high"
    assert client.get("/patrols/shifts/9999", headers=auth_headers).status_code == 404

    summary = client.get("/patrols/guards/GRD-001/summary", headers=auth_headers)
    assert summary.status_code == 200
    trend = summary.json()
    assert trend["shift_count"] == 3
    assert trend["average_score"] == 100.0
    assert trend["lowest_score"] == 100.0
    assert [item["score"] for item in trend["shifts"]] == [100.0, 100.0, 100.0]
    assert client.get("/patrols/guards/GRD-404/summary", headers=auth_headers).status_code == 404

    skipped = client.get("/patrols/shifts", params={"guard": "GRD-002"}, headers=auth_headers)
    skipped_id = skipped.json()["items"][0]["id"]
    skipped_detail = client.get(f"/patrols/shifts/{skipped_id}", headers=auth_headers).json()
    assert skipped_detail["coverage_pct"] < 100
    assert skipped_detail["sensitive_zone_coverage_pct"] == 0.0
    assert any(alert["detectors"] == ["zone_not_patrolled"] for alert in skipped_detail["alerts"])
    assert any(swipe["on_route"] for swipe in skipped_detail["timeline"])
    assert "Isolation Suite" in skipped_detail["alerts"][0]["reasons"][0]


def test_false_positive_patrol_alert_is_not_reopened(client, auth_headers):
    _install()
    listed = client.get("/patrols/shifts", params={"guard": "GRD-006"}, headers=auth_headers).json()
    alert_id = (
        listed
        and client.get(f"/patrols/shifts/{listed['items'][0]['id']}", headers=auth_headers).json()[
            "alerts"
        ][0]["id"]
    )
    marked = client.patch(
        f"/alerts/{alert_id}",
        json={"status": "false_positive", "note": "supervisor confirmed a vehicle patrol"},
        headers=auth_headers,
    )
    assert marked.status_code == 200
    follow_up = client.post(
        "/events",
        json={
            "badge_id": "EMP-210",
            "person_type": "employee",
            "door_id": "HC-N1",
            "zone": "Office North",
            "zone_sensitivity": "low",
            "occurred_at": "2026-01-06T15:00:00Z",
            "result": "granted",
        },
        headers=auth_headers,
    )
    assert follow_up.status_code == 201
    again = client.get(f"/alerts/{alert_id}", headers=auth_headers)
    assert again.json()["status"] == "false_positive"
    assert again.json()["note"] == "supervisor confirmed a vehicle patrol"


def test_patrol_alerts_do_not_spoil_access_metrics(client, auth_headers):
    frame = generate_events(42)
    buffer = io.StringIO()
    frame.to_csv(buffer, index=False)
    uploaded = client.post(
        "/events/upload",
        files={"file": ("logs.csv", buffer.getvalue(), "text/csv")},
        headers=auth_headers,
    )
    assert uploaded.status_code == 201
    _install()
    trained = client.post("/model/train", headers=auth_headers)
    assert trained.status_code == 200, trained.text
    body = trained.json()
    assert body["recall"] >= 0.8
    assert body["planted_events"] == sum(EXPECTED_COUNTS.values())
    assert "Patrol-quality alerts" in body["evaluation_note"]
    patrol = client.get("/alerts", params={"badge_id": "GRD-006"}, headers=auth_headers)
    assert patrol.status_code == 200
    assert patrol.json()["total"] == 1
    assert patrol.json()["items"][0]["detectors"] == ["no_patrol_in_shift"]
    with session_scope() as session:
        alerts = list(session.scalars(select(Alert)))
        events = {event.id: event for event in session.scalars(select(Event))}
    patrol_alerts = [alert for alert in alerts if alert.detectors == ["no_patrol_in_shift"]]
    assert patrol_alerts
    patrol_ids = {int(event_id) for alert in patrol_alerts for event_id in alert.event_ids or []}
    assert patrol_ids.isdisjoint(access_flagged_ids(alerts))
    false_positives = access_flagged_ids(alerts) - {
        event_id for event_id, event in events.items() if event.planted_anomaly
    }
    assert false_positives
    assert all(events[event_id].person_type != "guard" for event_id in false_positives)
