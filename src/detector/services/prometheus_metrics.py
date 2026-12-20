"""Prometheus series for the API process.

Request counters live in this process. Kafka totals, the active model id, and
feature PSI are gauges refreshed from the database on each scrape, because the
consumer and the trainer are not this process. Nothing here is a deployed
monitor. The series describe the local synthetic demo.
"""

from __future__ import annotations

import logging
import time

from fastapi import FastAPI, Request
from prometheus_client import (
    CONTENT_TYPE_PLAIN_0_0_4,
    Counter,
    Gauge,
    Histogram,
    disable_created_metrics,
    generate_latest,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.models import ModelVersion
from detector.services.kafka_metrics import kafka_snapshot

logger = logging.getLogger(__name__)

# Prometheus 2.55, the image in docker-compose, scrapes the 0.0.4 text format.
disable_created_metrics()

HTTP_REQUESTS = Counter(
    "detector_http_requests_total",
    "HTTP requests handled by this API process.",
    ["method", "path", "status"],
)
HTTP_LATENCY = Histogram(
    "detector_http_request_duration_seconds",
    "HTTP request latency in seconds, by route template.",
    ["method", "path"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
)
EVENTS_INGESTED = Counter(
    "detector_events_ingested_total",
    "Badge events stored by this process.",
    ["source"],
)
ALERTS_RAISED = Counter(
    "detector_alerts_raised_total",
    "Alerts inserted by this process. One alert increments each detector type on it.",
    ["type", "severity"],
)
SCORING_DURATION = Histogram(
    "detector_scoring_duration_seconds",
    "Seconds for one access scoring pass, including rules, IsolationForest, and the alert write.",
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30),
)
KAFKA_CONSUMED = Gauge(
    "detector_kafka_consumed",
    "Gate messages newly stored from Kafka, as last written by the consumer.",
)
KAFKA_DEDUPED = Gauge(
    "detector_kafka_deduped",
    "Kafka redeliveries skipped because eventId was already stored.",
)
KAFKA_DLQ = Gauge(
    "detector_kafka_dlq",
    "Messages the consumer published to the site.gate-events.dlq topic.",
)
KAFKA_LAG = Gauge(
    "detector_kafka_consumer_lag",
    "Last consumer lag sample, in messages. 0 until the consumer has recorded a sample.",
)
ACTIVE_MODEL_VERSION = Gauge(
    "detector_active_model_version",
    "Newest model_versions.id. 0 when no model has been trained.",
)
FEATURE_PSI = Gauge(
    "detector_feature_psi",
    "PSI of the recent window against the active model's training window.",
    ["feature"],
)
DRIFT_REFERENCE_SAMPLES = Gauge(
    "detector_drift_reference_samples",
    "Non-guard events in the active model's training window.",
)
DRIFT_RECENT_SAMPLES = Gauge(
    "detector_drift_recent_samples",
    "Non-guard events at or after the active model's training window end.",
)
WEBHOOK_DELIVERIES = Counter(
    "detector_webhook_deliveries_total",
    "Webhook delivery attempts finished by this process.",
    ["status", "event_type"],
)
WEBHOOK_DELIVERY_DURATION = Histogram(
    "detector_webhook_delivery_duration_seconds",
    "Seconds spent on one webhook HTTP POST, including signing.",
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
)
ALERT_ESCALATIONS = Counter(
    "detector_alert_escalations_total",
    "Open alerts marked escalated after missing the configured SLA.",
    ["severity"],
)

EXPOSITION_MEDIA_TYPE = CONTENT_TYPE_PLAIN_0_0_4


def install_http_metrics(app: FastAPI) -> None:
    """Record request count and latency on the route template, not the raw URL."""

    @app.middleware("http")
    async def _observe(request: Request, call_next):
        started = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            path = _route_template(request)
            method = request.method
            HTTP_REQUESTS.labels(method=method, path=path, status=str(status_code)).inc()
            HTTP_LATENCY.labels(method=method, path=path).observe(time.perf_counter() - started)


def render_metrics() -> bytes:
    return generate_latest()


def refresh_runtime_gauges(session: Session) -> None:
    """Copy database-backed gauges into the registry. Failures are logged per group."""

    try:
        _refresh_kafka(session)
    except Exception:
        logger.exception("kafka gauge refresh failed")
    try:
        _refresh_model_version(session)
    except Exception:
        logger.exception("model version gauge refresh failed")
    try:
        from detector.services.drift import publish_drift_gauges

        publish_drift_gauges(session)
    except Exception:
        logger.exception("drift gauge refresh failed")


def _refresh_kafka(session: Session) -> None:
    snapshot = kafka_snapshot(session)
    KAFKA_CONSUMED.set(int(snapshot["kafka_consumed"] or 0))
    KAFKA_DEDUPED.set(int(snapshot["kafka_deduped"] or 0))
    KAFKA_DLQ.set(int(snapshot["kafka_dlq"] or 0))
    lag = snapshot["kafka_consumer_lag"]
    KAFKA_LAG.set(0 if lag is None else int(lag))


def _refresh_model_version(session: Session) -> None:
    version_id = session.scalar(select(ModelVersion.id).order_by(ModelVersion.id.desc()).limit(1))
    ACTIVE_MODEL_VERSION.set(0 if version_id is None else int(version_id))


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    if isinstance(path, str) and path:
        return path
    return "unmatched"
