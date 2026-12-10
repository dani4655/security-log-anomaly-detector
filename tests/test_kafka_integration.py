"""One broker round-trip. CI sets REQUIRE_KAFKA_INTEGRATION=true."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess

import pytest
from sqlalchemy import func, select

from detector.config import get_settings
from detector.db import Base, get_engine, reset_engine, session_scope
from detector.models import Alert, Event, ProcessedEvent
from detector.services.gate_events import (
    DEMO_BADGE_ID,
    DEMO_EVENT_ID,
    DLQ_TOPIC,
    ERROR_REASON_HEADER,
    EVENT_ID_HEADER,
    GATE_TOPIC,
    after_hours_demo_payload,
)
from detector.services.kafka_metrics import kafka_snapshot

pytestmark = pytest.mark.kafka


def _require_broker() -> None:
    if os.environ.get("REQUIRE_KAFKA_INTEGRATION") != "true":
        pytest.skip(
            "Set REQUIRE_KAFKA_INTEGRATION=true to run the Testcontainers Kafka test. "
            "CI runs it in the docker job."
        )
    if shutil.which("docker") is None:
        pytest.fail("REQUIRE_KAFKA_INTEGRATION is set but docker is not on PATH")
    probe = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if probe.returncode != 0:
        pytest.fail("REQUIRE_KAFKA_INTEGRATION is set but the Docker daemon is not available")


def _kafka_container():
    try:
        from testcontainers.community.kafka import KafkaContainer
    except ImportError as exc:
        pytest.fail(f"testcontainers is required for the Kafka integration test: {exc}")
    return KafkaContainer


def test_consumer_dedupes_and_dead_letters_on_a_broker(tmp_path, monkeypatch):
    _require_broker()
    kafka_container = _kafka_container()
    url = "sqlite+pysqlite:///" + (tmp_path / "broker.db").as_posix()
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("KAFKA_ENABLED", "true")
    monkeypatch.setenv("KAFKA_GROUP_ID", "detector-it")
    monkeypatch.setenv("SEED_ON_STARTUP", "false")
    get_settings.cache_clear()
    reset_engine()
    try:
        with kafka_container().with_kraft() as kafka:
            bootstrap = kafka.get_bootstrap_server()
            monkeypatch.setenv("KAFKA_BOOTSTRAP_SERVERS", bootstrap)
            get_settings.cache_clear()
            reset_engine()
            Base.metadata.create_all(bind=get_engine())
            payload = json.dumps(after_hours_demo_payload()).encode()
            headers = [(EVENT_ID_HEADER, DEMO_EVENT_ID.encode())]
            asyncio.run(
                _produce(
                    bootstrap,
                    [
                        (payload, headers, DEMO_BADGE_ID.encode()),
                        (payload, headers, DEMO_BADGE_ID.encode()),
                        (b"not-json", [], b"42"),
                    ],
                )
            )
            from detector.consumer import run_consumer

            handled = asyncio.run(run_consumer(stop_after=3, max_seconds=60))
            assert handled == 3
            reasons = asyncio.run(_dlq_reasons(bootstrap))
    finally:
        reset_engine()
        get_settings.cache_clear()

    with session_scope() as session:
        events = session.scalar(select(func.count()).select_from(Event)) or 0
        processed = session.scalar(select(func.count()).select_from(ProcessedEvent)) or 0
        alerts = list(session.scalars(select(Alert)))
        stats = kafka_snapshot(session)
        stored = session.scalars(select(Event)).one()
    assert int(events) == 1
    assert int(processed) == 1
    assert stored.badge_id == DEMO_BADGE_ID
    assert stored.source == "kafka"
    assert any("off_hours_sensitive" in (alert.detectors or []) for alert in alerts)
    assert stats["kafka_consumed"] == 1
    assert stats["kafka_deduped"] == 1
    assert stats["kafka_dlq"] == 1
    assert reasons == ["malformed json"]


async def _produce(bootstrap: str, records: list[tuple[bytes, list, bytes]]) -> None:
    from aiokafka import AIOKafkaProducer

    producer = AIOKafkaProducer(bootstrap_servers=bootstrap, acks="all")
    await producer.start()
    try:
        for value, headers, key in records:
            await producer.send_and_wait(GATE_TOPIC, value=value, key=key, headers=headers)
    finally:
        await producer.stop()


async def _dlq_reasons(bootstrap: str) -> list[str]:
    from aiokafka import AIOKafkaConsumer

    consumer = AIOKafkaConsumer(
        DLQ_TOPIC,
        bootstrap_servers=bootstrap,
        group_id="detector-it-dlq",
        enable_auto_commit=False,
        auto_offset_reset="earliest",
    )
    await consumer.start()
    reasons: list[str] = []
    try:
        deadline = asyncio.get_event_loop().time() + 20
        while asyncio.get_event_loop().time() < deadline and not reasons:
            batches = await consumer.getmany(timeout_ms=1000, max_records=10)
            for messages in batches.values():
                for message in messages:
                    for key, value in message.headers or []:
                        if key == ERROR_REASON_HEADER and value:
                            reasons.append(value.decode())
    finally:
        await consumer.stop()
    return reasons
