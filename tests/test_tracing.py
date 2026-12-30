"""Consumer spans join the incoming W3C trace. Bad headers do not stop ingest."""

from __future__ import annotations

import asyncio
import json

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from detector.config import get_settings
from detector.db import Base, get_engine, reset_engine
from detector.services.gate_events import DEMO_EVENT_ID, after_hours_demo_payload
from detector.services.kafka_worker import ConsumedRecord, handle_record
from detector.tracing import configure_tracing, reset_tracing_for_tests

TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
SPAN_ID = "00f067aa0ba902b7"
TRACEPARENT = f"00-{TRACE_ID}-{SPAN_ID}-01"


@pytest.fixture
def tracing_db(tmp_path, monkeypatch):
    url = "sqlite+pysqlite:///" + (tmp_path / "trace.db").as_posix()
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("KAFKA_ENABLED", "false")
    monkeypatch.setenv("SEED_ON_STARTUP", "false")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    get_settings.cache_clear()
    reset_engine()
    reset_tracing_for_tests()
    exporter = InMemorySpanExporter()
    configure_tracing("security-log-anomaly-detector-consumer", exporter=exporter)
    Base.metadata.create_all(bind=get_engine())
    yield exporter
    reset_tracing_for_tests()
    reset_engine()
    get_settings.cache_clear()


class _Publisher:
    async def __call__(self, record: ConsumedRecord, reason: str) -> None:
        return None


def _record(headers: list[tuple[str, bytes]]) -> ConsumedRecord:
    payload = after_hours_demo_payload()
    return ConsumedRecord(
        value=json.dumps(payload).encode(),
        headers=tuple(headers),
        key=str(payload.get("personRef", "")).encode(),
    )


def test_consumer_span_keeps_the_incoming_trace_id(tracing_db):
    record = _record(
        [
            ("eventId", DEMO_EVENT_ID.encode()),
            ("traceparent", TRACEPARENT.encode()),
        ]
    )
    disposition = asyncio.run(handle_record(record, publish_dlq=_Publisher(), lag=0))
    assert disposition == "ingested"
    spans = tracing_db.get_finished_spans()
    consume = [span for span in spans if span.name == "kafka.consume"]
    assert consume
    assert format(consume[0].context.trace_id, "032x") == TRACE_ID
    scoring = [span for span in spans if span.name == "model.score"]
    assert scoring
    assert format(scoring[0].context.trace_id, "032x") == TRACE_ID
    assert "detector.rule_hits" in scoring[0].attributes
    assert "badge" not in "".join(scoring[0].attributes.keys())


def test_malformed_traceparent_does_not_break_consumption(tracing_db):
    record = _record(
        [
            ("eventId", DEMO_EVENT_ID.encode()),
            ("traceparent", b"not-a-traceparent"),
        ]
    )
    disposition = asyncio.run(handle_record(record, publish_dlq=_Publisher(), lag=0))
    assert disposition == "ingested"
    spans = tracing_db.get_finished_spans()
    consume = [span for span in spans if span.name == "kafka.consume"]
    assert consume
    assert format(consume[0].context.trace_id, "032x") != TRACE_ID
