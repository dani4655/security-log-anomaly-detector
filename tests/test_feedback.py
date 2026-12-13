"""Suppression matching, expiry, and feedback-aware retraining."""

from datetime import UTC, datetime, timedelta

import pandas as pd

from detector.models import Alert, Suppression
from detector.services.feedback import suppression_matches
from detector.services.metrics import holdout_start_for
from detector.services.model import fit_bundle

NOW = datetime(2026, 6, 1, tzinfo=UTC)
ALERT_AT = datetime(2026, 1, 21, 8, 14, tzinfo=UTC)


def _alert(**overrides) -> Alert:
    values = {
        "fingerprint": "abc",
        "badge_id": "EMP-001",
        "zone": "Isolation Suite",
        "door_id": "HC-C1",
        "zone_sensitivity": "critical",
        "severity": "critical",
        "score": 0.9,
        "reasons": ["test"],
        "detectors": ["off_hours_sensitive"],
        "event_ids": [1],
        "occurred_at": ALERT_AT,
        "status": "open",
    }
    values.update(overrides)
    return Alert(**values)


def _rule(**overrides) -> Suppression:
    values = {
        "badge_id": "EMP-001",
        "door_id": None,
        "zone": None,
        "starts_at": datetime(2026, 1, 21, tzinfo=UTC),
        "ends_at": datetime(2026, 1, 22, tzinfo=UTC),
        "expires_at": datetime(2030, 1, 1, tzinfo=UTC),
        "created_by": "analyst-1",
    }
    values.update(overrides)
    return Suppression(**values)


def test_suppression_matches_badge_door_or_zone_inside_the_window():
    alert = _alert()
    assert suppression_matches(_rule(), alert, NOW)
    assert not suppression_matches(_rule(badge_id="EMP-002"), alert, NOW)

    by_door = _rule(badge_id=None, door_id="HC-C1")
    assert suppression_matches(by_door, alert, NOW)
    other_door = _alert(door_id="HC-N1", zone="Office North", zone_sensitivity="low")
    assert not suppression_matches(by_door, other_door, NOW)

    by_zone = _rule(badge_id=None, zone="Isolation Suite")
    assert suppression_matches(by_zone, alert, NOW)
    other_zone = _alert(zone="Cafe", door_id="HC-A2", zone_sensitivity="low")
    assert not suppression_matches(by_zone, other_zone, NOW)

    rule = _rule()
    assert suppression_matches(_rule(), _alert(occurred_at=rule.starts_at), NOW)
    assert suppression_matches(_rule(), _alert(occurred_at=rule.ends_at), NOW)
    assert not suppression_matches(
        _rule(), _alert(occurred_at=rule.starts_at - timedelta(seconds=1)), NOW
    )
    assert not suppression_matches(
        _rule(), _alert(occurred_at=rule.ends_at + timedelta(seconds=1)), NOW
    )


def test_suppression_stops_at_expiry():
    alert = _alert()
    assert not suppression_matches(_rule(expires_at=NOW), alert, NOW)
    assert not suppression_matches(_rule(expires_at=NOW - timedelta(seconds=1)), alert, NOW)
    assert suppression_matches(_rule(expires_at=NOW + timedelta(seconds=1)), alert, NOW)


def test_fit_excludes_training_window_false_positives_only():
    start = datetime(2026, 1, 5, 15, tzinfo=UTC)
    rows = []
    for offset in range(40):
        door = "HC-N1" if offset % 2 == 0 else "HC-A2"
        zone = "Office North" if door == "HC-N1" else "Cafe"
        rows.append(
            {
                "event_id": offset + 1,
                "badge_id": "EMP-100",
                "door_id": door,
                "zone": zone,
                "zone_sensitivity": "low",
                "occurred_at": start + timedelta(hours=6 * offset),
                "result": "granted",
            }
        )
    frame = pd.DataFrame(rows)
    cutoff = holdout_start_for(list(frame["occurred_at"]))
    full = fit_bundle(frame, exclude_event_ids=set(), train_before=cutoff)
    without_early = fit_bundle(frame, exclude_event_ids={1}, train_before=cutoff)
    without_late = fit_bundle(frame, exclude_event_ids={40}, train_before=cutoff)

    assert full["feedback_policy"] == "exclude"
    assert without_early["n_events"] == full["n_events"] - 1
    assert without_early["excluded_event_ids"] == [1]
    assert without_early["excluded_event_count"] == 1
    assert without_late["n_events"] == full["n_events"]
    assert without_late["excluded_event_ids"] == []
    assert datetime.fromisoformat(full["holdout_start"]) == cutoff


def _event(**overrides) -> dict:
    body = {
        "badge_id": "EMP-300",
        "person_type": "employee",
        "door_id": "HC-N1",
        "zone": "Office North",
        "zone_sensitivity": "low",
        "occurred_at": "2026-01-06T15:00:00Z",
        "result": "granted",
    }
    body.update(overrides)
    return body


def test_suppression_keeps_the_alert_and_expiry_does_not_match(client, auth_headers):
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
    alert_id = client.get("/alerts", headers=auth_headers).json()["items"][0]["id"]

    expired = client.post(
        "/suppressions",
        json={
            "door_id": "HC-C1",
            "starts_at": "2026-01-21T00:00:00Z",
            "ends_at": "2026-01-22T00:00:00Z",
            "expires_at": "2020-01-01T00:00:00Z",
            "created_by": "analyst-1",
        },
        headers=auth_headers,
    )
    assert expired.status_code == 201
    assert expired.json()["active"] is False
    assert client.get("/alerts", headers=auth_headers).json()["total"] == 1

    outside = client.post(
        "/suppressions",
        json={
            "zone": "Cafe",
            "starts_at": "2026-01-21T00:00:00Z",
            "ends_at": "2026-01-22T00:00:00Z",
            "expires_at": "2030-01-01T00:00:00Z",
            "created_by": "analyst-1",
        },
        headers=auth_headers,
    )
    assert outside.status_code == 201
    assert client.get("/alerts", headers=auth_headers).json()["total"] == 1

    both = client.post(
        "/suppressions",
        json={
            "badge_id": "EMP-140",
            "door_id": "HC-C1",
            "starts_at": "2026-01-21T00:00:00Z",
            "ends_at": "2026-01-22T00:00:00Z",
            "expires_at": "2030-01-01T00:00:00Z",
            "created_by": "analyst-1",
        },
        headers=auth_headers,
    )
    assert both.status_code == 422
    unauthenticated = client.post(
        "/suppressions",
        json={
            "badge_id": "EMP-140",
            "starts_at": "2026-01-21T00:00:00Z",
            "ends_at": "2026-01-22T00:00:00Z",
            "expires_at": "2030-01-01T00:00:00Z",
            "created_by": "analyst-1",
        },
    )
    assert unauthenticated.status_code == 401

    matched = client.post(
        "/suppressions",
        json={
            "badge_id": "EMP-140",
            "starts_at": "2026-01-21T00:00:00Z",
            "ends_at": "2026-01-22T00:00:00Z",
            "expires_at": "2030-01-01T00:00:00Z",
            "created_by": "analyst-1",
            "note": "tailgating drill window",
        },
        headers=auth_headers,
    )
    assert matched.status_code == 201
    rule_id = matched.json()["id"]
    assert matched.json()["active"] is True
    assert client.get("/alerts", headers=auth_headers).json()["total"] == 0
    listed = client.get(
        "/alerts", params={"include_suppressed": "true"}, headers=auth_headers
    ).json()
    assert listed["total"] == 1
    assert listed["items"][0]["id"] == alert_id
    assert listed["items"][0]["suppressed"] is True
    assert listed["items"][0]["status"] == "open"
    fetched = client.get(f"/alerts/{alert_id}", headers=auth_headers)
    assert fetched.status_code == 200
    assert fetched.json()["suppressed"] is True

    removed = client.delete(f"/suppressions/{rule_id}", headers=auth_headers)
    assert removed.status_code == 204
    assert client.get("/alerts", headers=auth_headers).json()["total"] == 1
    assert client.get(f"/alerts/{alert_id}", headers=auth_headers).json()["suppressed"] is False
    assert client.delete("/suppressions/9999", headers=auth_headers).status_code == 404


def test_retrain_excludes_confirmed_false_positive_events(client, auth_headers):
    start = datetime(2026, 1, 5, 15, tzinfo=UTC)
    events = [
        _event(
            badge_id="EMP-301",
            door_id="HC-C1",
            zone="Isolation Suite",
            zone_sensitivity="critical",
            occurred_at="2026-01-06T08:14:00Z",
        )
    ]
    for day in range(12):
        for hour in range(8):
            moment = start + timedelta(days=day, hours=hour)
            events.append(_event(occurred_at=moment.strftime("%Y-%m-%dT%H:%M:%SZ")))
    uploaded = client.post("/events", json=events, headers=auth_headers)
    assert uploaded.status_code == 201, uploaded.text
    anomaly_id = uploaded.json()["event_ids"][0]

    trained = client.post("/model/train", headers=auth_headers)
    assert trained.status_code == 200, trained.text
    first = client.get("/model/versions", headers=auth_headers).json()
    assert len(first) == 1
    assert first[0]["excluded_event_count"] == 0
    assert first[0]["parameters"]["feedback_policy"] == "exclude"

    page = client.get("/alerts", params={"include_suppressed": "true"}, headers=auth_headers)
    match = next(item for item in page.json()["items"] if anomaly_id in item["event_ids"])
    rejected = client.patch(
        f"/alerts/{match['id']}",
        json={"status": "acknowledged", "feedback_reason": "maintenance"},
        headers=auth_headers,
    )
    assert rejected.status_code == 422
    invalid = client.patch(
        f"/alerts/{match['id']}",
        json={"status": "false_positive", "feedback_reason": "vacation", "note": "no"},
        headers=auth_headers,
    )
    assert invalid.status_code == 422
    marked = client.patch(
        f"/alerts/{match['id']}",
        json={
            "status": "false_positive",
            "feedback_reason": "known_shift_pattern",
            "note": "night crew is assigned to this door",
        },
        headers=auth_headers,
    )
    assert marked.status_code == 200
    assert marked.json()["feedback_reason"] == "known_shift_pattern"
    assert marked.json()["note"] == "night crew is assigned to this door"

    retrained = client.post("/model/train", headers=auth_headers)
    assert retrained.status_code == 200, retrained.text
    versions = client.get("/model/versions", headers=auth_headers).json()
    assert len(versions) == 2
    latest = versions[0]
    previous = versions[1]
    assert latest["excluded_event_count"] == 1
    assert latest["parameters"]["excluded_event_ids"] == [anomaly_id]
    assert latest["parameters"]["feedback_policy"] == "exclude"
    assert "excluded from the IsolationForest fit" in latest["parameters"]["feedback_note"]
    assert latest["training_events"] == previous["training_events"] - 1
    assert latest["window_start"] < latest["window_end"]
    assert latest["window_end"] == latest["holdout_start"]
    assert "in_sample" in latest["metrics"]
    assert "holdout" in latest["metrics"]
    holdout_start = datetime.fromisoformat(latest["holdout_start"])
    assert datetime(2026, 1, 6, 8, 14, tzinfo=UTC) < holdout_start
