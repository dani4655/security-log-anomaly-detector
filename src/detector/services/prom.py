"""Prometheus collectors for the API process.

Request counters and the scoring histogram live in this process. Kafka totals,
the active model version, and PSI are gauges refreshed from the database on
each scrape of ``GET /metrics``. The consumer writes Kafka totals in its own
process, so those gauges publish the latest stored sample.
"""

from __future__ import annotations

import logging
import time

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, Info, generate_latest
from starlette.requests import Request

from detector.services.kafka_metrics import kafka_snapshot
from detector.services.psi import DRIFT_FEATURES

logger = logging.getLogger(__name__)

LATENCY_BUCKETS = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.075,
    0.1,
    0.25,
    0.5,
    0.75,
    1.0,
    2.5,
    5.0,
    7.5,
    10.0,
)

HTTP_REQUESTS = Counter(
    "detector_http_requests_total",
    "HTTP requests by method, route template, and status code.",
    ["method", "route", "status"],
)
HTTP_LATENCY = Histogram(
    "detector_http_request_duration_seconds",
    "HTTP request latency in seconds by method and route template.",
    ["method", "route"],
    buckets=LATENCY_BUCKETS,
)
EVENTS_INGESTED = Counter(
    "detector_events_ingested_total",
    "Badge events stored, by ingest source.",
    ["source"],
)
ALERTS_RAISED = Counter(
    "detector_alerts_raised_total",
    "Detectors on newly inserted alerts, by type and severity.",
    ["alert_type", "severity"],
)
SCORING_LATENCY = Histogram(
    "detector_scoring_latency_seconds",
    "Seconds to score the stored occupant log with the active IsolationForest.",
    buckets=LATENCY_BUCKETS,
)
KAFKA_CONSUMED = Gauge(
    "detector_kafka_consumed",
    "Gate messages stored from Kafka, from the latest database sample.",
)
KAFKA_DEDUPED = Gauge(
    "detector_kafka_deduped",
    "Redelivered Kafka messages skipped, from the latest database sample.",
)
KAFKA_DLQ = Gauge(
    "detector_kafka_dlq",
    "Messages published to the dead-letter topic, from the latest database sample.",
)
KAFKA_LAG = Gauge(
    "detector_kafka_consumer_lag",
    "Latest consumer lag sample, summed across assigned partitions. 0 until a sample exists.",
)
FEATURE_PSI = Gauge(
    "detector_feature_psi",
    "Population Stability Index of recent occupant events against the training window.",
    ["feature"],
)
DRIFT_REFERENCE_SAMPLES = Gauge(
    "detector_drift_reference_samples",
    "Occupant events in the active model's training window.",
)
DRIFT_RECENT_SAMPLES = Gauge(
    "detector_drift_recent_samples",
    "Occupant events at or after the active model's training-window end.",
)
MODEL_VERSION = Gauge(
    "detector_active_model_version",
    "Id of the active model_versions row. 0 when no version has been stored.",
)
MODEL_INFO = Info(
    "detector_active_model",
    "Active IsolationForest version used for scoring.",
)

for _feature in DRIFT_FEATURES:
    FEATURE_PSI.labels(feature=_feature).set(0)
MODEL_INFO.info({"trained_at": "none", "version": "none"})


async def observe_requests(request: Request, call_next):
    """Record request count and latency. Scrapes of /metrics are left out."""

    if request.url.path == "/metrics":
        return await call_next(request)
    started = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        route = request.scope.get("route")
        path = getattr(route, "path", None) or "unmatched"
        elapsed = time.perf_counter() - started
        HTTP_REQUESTS.labels(method=request.method, route=path, status=str(status_code)).inc()
        HTTP_LATENCY.labels(method=request.method, route=path).observe(elapsed)


def refresh_prometheus(session) -> None:
    """Publish database-backed gauges. In-process counters are left as they are."""

    _refresh_kafka(session)
    _refresh_model_and_drift(session)


def render_metrics() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST


def _refresh_kafka(session) -> None:
    snapshot = kafka_snapshot(session)
    KAFKA_CONSUMED.set(int(snapshot["kafka_consumed"] or 0))
    KAFKA_DEDUPED.set(int(snapshot["kafka_deduped"] or 0))
    KAFKA_DLQ.set(int(snapshot["kafka_dlq"] or 0))
    lag = snapshot["kafka_consumer_lag"]
    KAFKA_LAG.set(0 if lag is None else int(lag))


def _refresh_model_and_drift(session) -> None:
    # Imported here so pipeline can import this module without a cycle.
    from detector.services.drift import measure_drift

    try:
        report = measure_drift(session, persist=False)
    except Exception:
        logger.exception("drift gauges were not refreshed")
        return
    if report is None:
        MODEL_VERSION.set(0)
        MODEL_INFO.info({"trained_at": "none", "version": "none"})
        DRIFT_REFERENCE_SAMPLES.set(0)
        DRIFT_RECENT_SAMPLES.set(0)
        for feature in DRIFT_FEATURES:
            FEATURE_PSI.labels(feature=feature).set(0)
        return
    version = report["model_version_id"]
    trained_at = report["trained_at"]
    trained = trained_at.isoformat() if trained_at is not None else "none"
    MODEL_VERSION.set(0 if version is None else int(version))
    MODEL_INFO.info({"trained_at": trained, "version": "none" if version is None else str(version)})
    DRIFT_REFERENCE_SAMPLES.set(report["reference_samples"])
    DRIFT_RECENT_SAMPLES.set(report["recent_samples"])
    for feature in report["features"]:
        psi = feature["psi"]
        FEATURE_PSI.labels(feature=feature["feature"]).set(0 if psi is None else float(psi))
