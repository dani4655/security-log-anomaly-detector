"""HTTP integration tests."""

from detector.synthetic import EXPECTED_COUNTS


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


def test_health_and_docs_do_not_require_a_key(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["database"] == "ok"
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/docs").status_code == 200


def test_missing_and_wrong_api_key(client):
    assert client.get("/alerts").status_code == 401
    assert client.get("/alerts", headers={"X-API-Key": "nope"}).status_code == 401


def test_openapi_lists_every_operation(client):
    spec = client.get("/openapi.json").json()
    operations = []
    for path, methods in spec["paths"].items():
        for method in methods:
            if method in {"get", "post", "patch", "put", "delete"}:
                operations.append(f"{method.upper()} {path}")
    assert sorted(operations) == sorted(
        [
            "GET /health",
            "GET /metrics",
            "POST /auth/token",
            "POST /events",
            "POST /events/upload",
            "GET /alerts",
            "GET /alerts/{alert_id}",
            "POST /alerts/{alert_id}/investigation",
            "PATCH /alerts/{alert_id}",
            "GET /badges/{badge_id}/profile",
            "POST /model/train",
            "GET /model/metrics",
            "GET /model/drift",
            "GET /model/versions",
            "POST /suppressions",
            "GET /suppressions",
            "DELETE /suppressions/{suppression_id}",
            "GET /patrols/routes",
            "POST /patrols/routes",
            "GET /patrols/shifts",
            "GET /patrols/shifts/{shift_id}",
            "GET /patrols/guards/{badge_id}/summary",
            "POST /webhooks",
            "GET /webhooks",
            "GET /webhooks/deliveries",
            "POST /webhooks/deliveries/{delivery_id}/replay",
            "POST /webhooks/dispatch-once",
            "POST /webhooks/escalate-once",
            "PATCH /webhooks/{webhook_id}",
            "DELETE /webhooks/{webhook_id}",
        ]
    )
    assert "ApiKey" in spec["components"]["securitySchemes"]
    assert "Bearer" in spec["components"]["securitySchemes"]


def test_single_event_profile_and_no_alert_during_staffed_hours(client, auth_headers):
    created = client.post("/events", json=_event(), headers=auth_headers)
    assert created.status_code == 201
    body = created.json()
    assert body["inserted"] == 1
    assert body["alerts_created"] == 0
    profile = client.get("/badges/EMP-100/profile", headers=auth_headers)
    assert profile.status_code == 200
    payload = profile.json()
    assert payload["event_count"] == 1
    assert payload["denial_rate"] == 0
    assert payload["zones"][0]["zone"] == "Office North"
    assert payload["busiest_hour"] == 9
    assert client.get("/badges/EMP-404/profile", headers=auth_headers).status_code == 404


def test_off_hours_alert_filters_and_disposition(client, auth_headers):
    created = client.post(
        "/events",
        json=_event(
            badge_id="EMP-140",
            door_id="HC-C1",
            zone="Isolation Suite",
            zone_sensitivity="critical",
            occurred_at="2026-01-21T08:14:00Z",
        ),
        headers=auth_headers,
    )
    assert created.status_code == 201
    assert created.json()["alerts_created"] == 1

    listed = client.get(
        "/alerts",
        params={"severity": "critical", "zone": "Isolation Suite", "date": "2026-01-21"},
        headers=auth_headers,
    )
    assert listed.status_code == 200
    page = listed.json()
    assert page["total"] == 1
    alert = page["items"][0]
    assert alert["score"] > 0
    assert alert["reasons"]
    assert "outside staffed hours" in alert["reasons"][0]
    assert "off_hours_sensitive" in alert["detectors"]

    fetched = client.get(f"/alerts/{alert['id']}", headers=auth_headers)
    assert fetched.status_code == 200
    assert client.get("/alerts/9999", headers=auth_headers).status_code == 404

    acknowledged = client.patch(
        f"/alerts/{alert['id']}",
        json={"status": "acknowledged", "note": "reviewed"},
        headers=auth_headers,
    )
    assert acknowledged.status_code == 200
    assert acknowledged.json()["status"] == "acknowledged"

    missing_note = client.patch(
        f"/alerts/{alert['id']}",
        json={"status": "false_positive"},
        headers=auth_headers,
    )
    assert missing_note.status_code == 422
    marked = client.patch(
        f"/alerts/{alert['id']}",
        json={"status": "false_positive", "note": "scheduled maintenance window"},
        headers=auth_headers,
    )
    assert marked.status_code == 200
    assert marked.json()["status"] == "false_positive"
    assert marked.json()["note"] == "scheduled maintenance window"

    follow_up = client.post("/events", json=_event(badge_id="EMP-141"), headers=auth_headers)
    assert follow_up.status_code == 201
    again = client.get(f"/alerts/{alert['id']}", headers=auth_headers)
    assert again.json()["status"] == "false_positive"
    assert again.json()["note"] == "scheduled maintenance window"


def test_batch_json_and_array(client, auth_headers):
    batch = client.post(
        "/events",
        json={"events": [_event(badge_id="EMP-150"), _event(badge_id="EMP-151")]},
        headers=auth_headers,
    )
    assert batch.status_code == 201
    assert batch.json()["inserted"] == 2
    as_list = client.post(
        "/events",
        json=[_event(badge_id="EMP-152"), _event(badge_id="EMP-153")],
        headers=auth_headers,
    )
    assert as_list.status_code == 201
    assert as_list.json()["inserted"] == 2


def test_unknown_door_is_rejected(client, auth_headers):
    response = client.post(
        "/events",
        json=_event(door_id="HC-NOPE", zone="Nowhere", zone_sensitivity="low"),
        headers=auth_headers,
    )
    assert response.status_code == 422
    assert client.get("/alerts", headers=auth_headers).json()["total"] == 0


def test_csv_upload_and_bad_header(client, auth_headers):
    csv_text = (
        "badge_id,person_type,door_id,zone,zone_sensitivity,occurred_at,result\n"
        "EMP-160,employee,HC-N1,Office North,low,2026-01-06T15:00:00Z,granted\n"
    )
    uploaded = client.post(
        "/events/upload",
        files={"file": ("logs.csv", csv_text, "text/csv")},
        headers=auth_headers,
    )
    assert uploaded.status_code == 201
    assert uploaded.json()["inserted"] == 1
    bad = client.post(
        "/events/upload",
        files={"file": ("logs.csv", "badge_id\nEMP-1\n", "text/csv")},
        headers=auth_headers,
    )
    assert bad.status_code == 400


def test_alert_pagination(client, auth_headers):
    for number in range(3):
        response = client.post(
            "/events",
            json=_event(
                badge_id=f"EMP-17{number}",
                door_id="HC-H1",
                zone="Server Hall",
                zone_sensitivity="high",
                occurred_at=f"2026-01-2{number + 1}T08:30:00Z",
            ),
            headers=auth_headers,
        )
        assert response.status_code == 201
        assert response.json()["alerts_created"] == 1
    page = client.get("/alerts", params={"limit": 2, "offset": 0}, headers=auth_headers)
    assert page.json()["total"] == 3
    assert len(page.json()["items"]) == 2
    rest = client.get("/alerts", params={"limit": 2, "offset": 2}, headers=auth_headers)
    assert len(rest.json()["items"]) == 1


def test_train_rejects_a_short_log_and_metrics_are_absent(client, auth_headers):
    client.post("/events", json=_event(), headers=auth_headers)
    trained = client.post("/model/train", headers=auth_headers)
    assert trained.status_code == 400
    assert client.get("/model/metrics", headers=auth_headers).status_code == 404


def test_zone_mismatch_rejected(client, auth_headers):
    response = client.post(
        "/events",
        json=_event(zone="Cafe", zone_sensitivity="low"),
        headers=auth_headers,
    )
    assert response.status_code == 422


def test_expected_anomaly_catalog_is_documented():
    assert set(EXPECTED_COUNTS) == {
        "off_hours",
        "impossible_travel",
        "concurrent_use",
        "denial_burst",
        "first_time_zone",
        "odd_hour",
        "weekend_access",
    }
