"""Mapping from the site-access-manager v1 gate contract onto EventCreate."""

import json
from datetime import UTC

from detector.config import get_settings
from detector.services.gate_events import (
    DEMO_BADGE_ID,
    DEMO_EVENT_ID,
    DEMO_OCCURRED_AT,
    DLQ_TOPIC,
    GATE_TOPIC,
    MappingError,
    after_hours_demo_payload,
    parse_gate_event,
)

ENTRY = {
    "schemaVersion": 1,
    "eventId": "6f1c0b5e-1a2b-4c3d-8e9f-0a1b2c3d4e5f",
    "eventType": "gate.entry",
    "occurredAt": "2026-12-09T08:15:00Z",
    "siteZone": "PRODUCTION",
    "readerId": "Gate A",
    "personRef": "42",
    "result": "granted",
    "reason": None,
    "personType": "visitor",
    "zoneSensitivity": "medium",
}


def _parse(payload: dict, headers: list[tuple[str, bytes]] | None = None):
    return parse_gate_event(json.dumps(payload).encode(), headers or [])


def test_gate_entry_matches_the_v1_contract():
    event_id, event = _parse(ENTRY)
    assert event_id == ENTRY["eventId"]
    assert event.badge_id == "42"
    assert event.person_type == "visitor"
    assert event.door_id == "Gate A"
    assert event.zone == "PRODUCTION"
    assert event.zone_sensitivity == "medium"
    assert event.result == "granted"
    assert event.planted_anomaly is False
    assert event.anomaly_type is None
    assert event.occurred_at.tzinfo is UTC
    assert event.occurred_at.isoformat() == "2026-12-09T08:15:00+00:00"


def test_denied_read_keeps_the_reason_as_anomaly_type():
    payload = {
        **ENTRY,
        "eventId": "91aa0c44-7b10-4f5e-9c2a-11b0c0ffee01",
        "eventType": "gate.denied",
        "result": "denied",
        "reason": "ALREADY_ON_SITE",
    }
    _, event = _parse(payload)
    assert event.result == "denied"
    assert event.anomaly_type == "ALREADY_ON_SITE"


def test_exit_is_stored_as_granted():
    payload = {**ENTRY, "eventType": "gate.exit", "result": "granted"}
    _, event = _parse(payload)
    assert event.result == "granted"
    assert event.anomaly_type is None


def test_event_id_header_wins_and_a_missing_header_uses_the_payload():
    header_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    event_id, _ = _parse(ENTRY, [("eventId", header_id.encode())])
    assert event_id == header_id
    fallback, _ = _parse(ENTRY, [])
    assert fallback == ENTRY["eventId"]


def test_reader_id_is_shortened_to_32_characters():
    payload = {**ENTRY, "readerId": "G" * 40}
    _, event = _parse(payload)
    assert event.door_id == "G" * 32


def test_unknown_schema_version_and_malformed_json():
    with_version = {**ENTRY, "schemaVersion": 2}
    try:
        _parse(with_version)
    except MappingError as exc:
        assert exc.reason == "unknown schema version: 2"
    else:
        raise AssertionError("expected MappingError")
    try:
        parse_gate_event(b"{", [])
    except MappingError as exc:
        assert exc.reason == "malformed json"
    else:
        raise AssertionError("expected MappingError")


def test_permit_events_are_rejected():
    payload = {
        **ENTRY,
        "eventType": "permit.approved",
        "result": "approved",
        "readerId": None,
        "reason": "Induction is on file",
        "zoneSensitivity": "high",
    }
    try:
        _parse(payload)
    except MappingError as exc:
        assert exc.reason == "permit events are not door reads"
    else:
        raise AssertionError("expected MappingError")


def test_result_must_match_the_event_type():
    payload = {**ENTRY, "eventType": "gate.denied", "result": "granted"}
    try:
        _parse(payload)
    except MappingError as exc:
        assert exc.reason == "malformed message: result does not match eventType"
    else:
        raise AssertionError("expected MappingError")


def test_after_hours_demo_payload_is_a_catalog_door():
    payload = after_hours_demo_payload()
    event_id, event = _parse(payload)
    assert event_id == DEMO_EVENT_ID
    assert event.badge_id == DEMO_BADGE_ID
    assert event.door_id == "HC-C1"
    assert event.zone == "Isolation Suite"
    assert event.zone_sensitivity == "critical"
    assert event.occurred_at.isoformat() == "2026-01-21T08:14:00+00:00"
    assert payload["occurredAt"] == DEMO_OCCURRED_AT


def test_topic_defaults_match_the_contract(monkeypatch):
    monkeypatch.delenv("KAFKA_TOPIC", raising=False)
    monkeypatch.delenv("KAFKA_DLQ_TOPIC", raising=False)
    monkeypatch.setenv("KAFKA_ENABLED", "false")
    get_settings.cache_clear()
    settings = get_settings()
    assert settings.kafka_enabled is False
    assert settings.kafka_topic == GATE_TOPIC == "site.gate-events"
    assert settings.kafka_dlq_topic == DLQ_TOPIC == "site.gate-events.dlq"
    get_settings.cache_clear()
