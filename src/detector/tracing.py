"""OpenTelemetry setup and W3C trace-context helpers.

Tracing stays off unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set, or a test
installs an in-memory exporter. Missing or malformed `traceparent` headers
are ignored so Kafka consumption keeps going.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.propagate import extract, inject
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import Span, Status, StatusCode

from detector.config import get_settings

logger = logging.getLogger(__name__)

TRACEPARENT = "traceparent"
TRACESTATE = "tracestate"
_TRACEPARENT = re.compile(r"^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")

_configured = False
_memory_exporter: SpanExporter | None = None


def tracing_enabled() -> bool:
    settings = get_settings()
    return bool(settings.otel_exporter_otlp_endpoint.strip()) or _memory_exporter is not None


def configure_tracing(
    service_name: str | None = None, *, exporter: SpanExporter | None = None
) -> None:
    """Install a tracer provider once. Tests pass an in-memory exporter."""

    global _configured, _memory_exporter
    if exporter is not None:
        _memory_exporter = exporter
    if not tracing_enabled():
        return
    if _configured:
        return
    settings = get_settings()
    name = service_name or settings.otel_service_name
    provider = TracerProvider(resource=Resource.create({"service.name": name}))
    if exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    endpoint = settings.otel_exporter_otlp_endpoint.strip()
    if endpoint:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(
            BatchSpanProcessor(OTLPSpanExporter(endpoint=_traces_endpoint(endpoint)))
        )
    trace.set_tracer_provider(provider)
    _configured = True
    logger.info("tracing enabled service=%s endpoint=%s", name, endpoint or "memory")


def shutdown_tracing() -> None:
    provider = trace.get_tracer_provider()
    shutdown = getattr(provider, "shutdown", None)
    if callable(shutdown):
        shutdown()


def reset_tracing_for_tests() -> None:
    """Drop the process tracer so a later test can install a fresh exporter."""

    global _configured, _memory_exporter
    shutdown_tracing()
    _configured = False
    _memory_exporter = None
    trace._TRACER_PROVIDER = None  # noqa: SLF001
    trace._TRACER_PROVIDER_SET_ONCE._done = False  # noqa: SLF001


def instrument_fastapi(app: Any) -> None:
    if not tracing_enabled():
        return
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    FastAPIInstrumentor.instrument_app(app, excluded_urls="health,metrics")


def instrument_sqlalchemy(engine: Any) -> None:
    if not tracing_enabled():
        return
    from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor

    SQLAlchemyInstrumentor().instrument(engine=engine)


def instrument_httpx() -> None:
    if not tracing_enabled():
        return
    from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

    HTTPXClientInstrumentor().instrument()


def current_traceparent() -> str | None:
    carrier: dict[str, str] = {}
    inject(carrier)
    return normalize_traceparent(carrier.get(TRACEPARENT))


def current_tracestate() -> str | None:
    carrier: dict[str, str] = {}
    inject(carrier)
    value = carrier.get(TRACESTATE)
    if value is None:
        return None
    text = value.strip()
    return text or None


def headers_to_carrier(
    headers: tuple[tuple[str, bytes | None], ...] | list[tuple[str, bytes | None]],
) -> dict[str, str]:
    carrier: dict[str, str] = {}
    for key, value in headers:
        if value is None:
            continue
        name = key.decode("utf-8") if isinstance(key, bytes) else str(key)
        try:
            carrier[name.lower()] = value.decode("utf-8")
        except UnicodeDecodeError:
            continue
    return carrier


def extract_context(headers: tuple[tuple[str, bytes | None], ...] | Mapping[str, str]) -> Context:
    if isinstance(headers, Mapping):
        carrier = {str(key).lower(): str(value) for key, value in headers.items()}
    else:
        carrier = headers_to_carrier(headers)
    parent = normalize_traceparent(carrier.get(TRACEPARENT))
    if parent is None:
        carrier.pop(TRACEPARENT, None)
        carrier.pop(TRACESTATE, None)
        return Context()
    carrier[TRACEPARENT] = parent
    try:
        return extract(carrier, getter=_DictGetter())
    except Exception:
        logger.info("ignoring malformed trace context")
        return Context()


def normalize_traceparent(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip().lower()
    if not _TRACEPARENT.fullmatch(text):
        return None
    if text.startswith("ff-") or "-00000000000000000000000000000000-" in text:
        return None
    return text


def tracer() -> trace.Tracer:
    return trace.get_tracer("security-log-anomaly-detector")


@contextmanager
def consume_span(
    headers: tuple[tuple[str, bytes | None], ...], *, name: str = "kafka.consume"
) -> Iterator[Span]:
    configure_tracing("security-log-anomaly-detector-consumer")
    context = extract_context(headers)
    with tracer().start_as_current_span(
        name, context=context, kind=trace.SpanKind.CONSUMER
    ) as span:
        yield span


@contextmanager
def scoring_span(*, event_count: int) -> Iterator[Span]:
    with tracer().start_as_current_span("model.score") as span:
        span.set_attribute("detector.event_count", event_count)
        yield span


def set_scoring_attributes(
    span: Span, *, anomaly_score: float | None, rule_hits: list[str]
) -> None:
    if anomaly_score is not None:
        span.set_attribute("detector.anomaly_score", float(anomaly_score))
    span.set_attribute("detector.rule_hits", ",".join(rule_hits))
    span.set_attribute("detector.rule_hit_count", len(rule_hits))


@contextmanager
def webhook_span(traceparent: str | None, tracestate: str | None) -> Iterator[Span]:
    context = extract_context({TRACEPARENT: traceparent or "", TRACESTATE: tracestate or ""})
    with tracer().start_as_current_span(
        "webhook.deliver", context=context, kind=trace.SpanKind.PRODUCER
    ) as span:
        yield span


def record_error(span: Span, exc: BaseException) -> None:
    span.record_exception(exc)
    span.set_status(Status(StatusCode.ERROR, str(exc)))


def _traces_endpoint(endpoint: str) -> str:
    trimmed = endpoint.rstrip("/")
    if trimmed.endswith("/v1/traces"):
        return trimmed
    return trimmed + "/v1/traces"


class _DictGetter:
    def get(self, carrier: Mapping[str, str], key: str) -> list[str] | None:
        value = carrier.get(key)
        if value is None:
            return None
        return [value]

    def keys(self, carrier: Mapping[str, str]) -> list[str]:
        return list(carrier.keys())
