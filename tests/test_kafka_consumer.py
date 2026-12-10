"""Dedupe, dead-letter routing, and retry without a broker."""

import asyncio
import json

import pytest
from sqlalchemy import func, select

from detector.config import get_settings
from detector.db import Base, get_engine, reset_engine, session_scope
from detector.models import Alert, Event, ProcessedEvent
from detector.services.gate_events import (
    DEMO_BADGE_ID,
    DEMO_EVENT_ID,
    ERROR_REASON_HEADER,
    after_hours_demo_payload,
)
from detector.services.kafka_metrics import kafka_snapshot
from detector.services.kafka_worker import (
    ConsumedRecord,
    TransientDatabaseError,
    dlq_headers,
    handle_record,
    process_and_commit,
)


@pytest.fixture
def database(tmp_path, monkeypatch):
    url = "sqlite+pysqlite:///" + (tmp_path / "kafka.db").as_posix()
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("KAFKA_ENABLED", "false")
    monkeypatch.setenv("SEED_ON_STARTUP", "false")
    get_settings.cache_clear()
    reset_engine()
    Base.metadata.create_all(bind=get_engine())
    yield
    reset_engine()
    get_settings.cache_clear()


class _Publisher:
    def __init__(self) -> None:
        self.sent: list[tuple[ConsumedRecord, str]] = []

    async def __call__(self, record: ConsumedRecord, reason: str) -> None:
        self.sent.append((record, reason))


def _record(payload: dict, headers: list[tuple[str, bytes]] | None = None) -> ConsumedRecord:
    return ConsumedRecord(
        value=json.dumps(payload).encode(),
        headers=tuple(headers or []),
        key=str(payload.get("personRef", "")).encode(),
    )


def _counts() -> tuple[int, int, int]:
    with session_scope() as session:
        events = session.scalar(select(func.count()).select_from(Event)) or 0
        processed = session.scalar(select(func.count()).select_from(ProcessedEvent)) or 0
        alerts = session.scalar(select(func.count()).select_from(Alert)) or 0
    return int(events), int(processed), int(alerts)


def test_duplicate_event_id_is_ingested_once_and_then_skipped(database):
    publisher = _Publisher()
    record = _record(
        after_hours_demo_payload(),
        [("eventId", DEMO_EVENT_ID.encode())],
    )

    first = asyncio.run(handle_record(record, publish_dlq=publisher, lag=4))
    second = asyncio.run(handle_record(record, publish_dlq=publisher, lag=1))

    assert first == "ingested"
    assert second == "deduped"
    assert publisher.sent == []
    assert _counts() == (1, 1, 1)
    with session_scope() as session:
        stored = session.scalars(select(Event)).one()
        alert = session.scalars(select(Alert)).one()
        stats = kafka_snapshot(session)
    assert stored.badge_id == DEMO_BADGE_ID
    assert stored.source == "kafka"
    assert stored.door_id == "HC-C1"
    assert stored.planted_anomaly is False
    assert "off_hours_sensitive" in alert.detectors
    assert stats == {
        "kafka_consumed": 1,
        "kafka_deduped": 1,
        "kafka_dlq": 0,
        "kafka_consumer_lag": 1,
    }


def test_malformed_json_and_unknown_version_go_to_the_dlq(database):
    publisher = _Publisher()
    malformed = ConsumedRecord(value=b"not-json", key=b"42")
    unknown = _record({**after_hours_demo_payload(), "schemaVersion": 9})

    assert asyncio.run(handle_record(malformed, publish_dlq=publisher)) == "dlq"
    assert asyncio.run(handle_record(unknown, publish_dlq=publisher)) == "dlq"

    assert [reason for _, reason in publisher.sent] == [
        "malformed json",
        "unknown schema version: 9",
    ]
    assert _counts() == (0, 0, 0)
    with session_scope() as session:
        assert kafka_snapshot(session)["kafka_dlq"] == 2


def test_sam_cleanroom_event_is_ingested_and_scored(database):
    """A demo-seed zone code and gate name are stored and scored, not dead-lettered."""

    publisher = _Publisher()
    payload = {
        "schemaVersion": 1,
        "eventId": "91aa0c44-7b10-4f5e-9c2a-11b0c0ffee01",
        "eventType": "gate.entry",
        "occurredAt": "2026-01-21T08:14:00Z",
        "siteZone": "CLEANROOM",
        "readerId": "Gate A",
        "personRef": "15",
        "result": "granted",
        "reason": None,
        "personType": "visitor",
        "zoneSensitivity": "high",
    }
    record = _record(payload, [("eventId", payload["eventId"].encode())])

    assert asyncio.run(handle_record(record, publish_dlq=publisher)) == "ingested"
    assert publisher.sent == []
    with session_scope() as session:
        stored = session.scalars(select(Event)).one()
        alert = session.scalars(select(Alert)).one()
    assert stored.badge_id == "15"
    assert stored.door_id == "GA-CLEANROOM"
    assert stored.zone == "CLEANROOM"
    assert stored.zone_sensitivity == "high"
    assert stored.source == "kafka"
    assert "off_hours_sensitive" in alert.detectors
    assert alert.severity == "high"
    assert alert.zone == "CLEANROOM"


def test_catalog_mismatch_is_dead_lettered_and_not_stored(database):
    publisher = _Publisher()
    payload = after_hours_demo_payload()
    payload["readerId"] = "Side Door"
    payload["siteZone"] = "NOWHERE"
    payload["zoneSensitivity"] = "low"
    record = _record(payload, [("eventId", DEMO_EVENT_ID.encode())])

    disposition = asyncio.run(handle_record(record, publish_dlq=publisher))

    assert disposition == "dlq"
    assert publisher.sent[0][1].startswith("Events do not match the site catalog")
    assert _counts() == (0, 0, 0)

    good = _record(after_hours_demo_payload(), [("eventId", DEMO_EVENT_ID.encode())])
    assert asyncio.run(handle_record(good, publish_dlq=publisher)) == "ingested"
    assert _counts() == (1, 1, 1)


def test_dlq_header_keeps_the_event_id_and_adds_the_reason():
    record = ConsumedRecord(
        value=b"{}",
        headers=(("eventId", b"b1d4e000-0000-4000-8000-000000000c01"),),
    )
    headers = dlq_headers(record, "malformed json")
    assert headers == [
        ("eventId", b"b1d4e000-0000-4000-8000-000000000c01"),
        (ERROR_REASON_HEADER, b"malformed json"),
    ]


def test_transient_database_errors_retry_and_commit_only_after_success():
    publisher = _Publisher()
    attempts = {"n": 0}
    order: list[str] = []

    def apply(event_id, event, lag):
        attempts["n"] += 1
        order.append("apply")
        if attempts["n"] < 4:
            raise TransientDatabaseError("database is restarting")
        return "ingested"

    async def commit():
        order.append("commit")

    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    disposition = asyncio.run(
        process_and_commit(
            _record(after_hours_demo_payload()),
            publish_dlq=publisher,
            commit=commit,
            apply=apply,
            sleep=sleep,
            retry_min=0.5,
            retry_max=30,
        )
    )

    assert disposition == "ingested"
    assert publisher.sent == []
    assert attempts["n"] == 4
    assert sleeps == [0.5, 1.0, 2.0]
    assert order == ["apply", "apply", "apply", "apply", "commit"]


def test_offset_stays_uncommitted_while_the_database_is_down():
    order: list[str] = []

    def apply(event_id, event, lag):
        order.append("apply")
        raise TransientDatabaseError("down")

    async def commit():
        order.append("commit")

    async def sleep(_seconds: float) -> None:
        raise RuntimeError("stop")

    with pytest.raises(RuntimeError, match="stop"):
        asyncio.run(
            process_and_commit(
                _record(after_hours_demo_payload()),
                publish_dlq=_Publisher(),
                commit=commit,
                apply=apply,
                sleep=sleep,
            )
        )
    assert order == ["apply"]


def test_metrics_endpoint_stays_404_until_a_model_exists(client, auth_headers, monkeypatch):
    monkeypatch.setenv("KAFKA_ENABLED", "false")
    get_settings.cache_clear()
    from detector.services.kafka_metrics import bump

    with session_scope() as session:
        bump(session, consumed=3, deduped=1, dlq=2, lag=8)
    response = client.get("/model/metrics", headers=auth_headers)
    assert response.status_code == 404
    get_settings.cache_clear()


def test_consumer_main_stays_offline_when_kafka_is_disabled(monkeypatch):
    monkeypatch.setenv("KAFKA_ENABLED", "false")
    get_settings.cache_clear()

    def fail(*_args, **_kwargs):
        raise AssertionError("consumer connected")

    monkeypatch.setattr("detector.consumer.run_consumer", fail)
    from detector.consumer import main

    main()
    get_settings.cache_clear()
