"""FastAPI application."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI

from detector import __version__
from detector.api import private_router, public_router
from detector.auth_api import router as auth_router
from detector.config import get_settings
from detector.db import session_scope
from detector.rate_limit import limiter_from_settings
from detector.seed import ensure_demo_data
from detector.services.prometheus_metrics import install_http_metrics
from detector.tokens import ensure_jwt_secret
from detector.tracing import configure_tracing, instrument_fastapi, instrument_httpx
from detector.webhook_api import router as webhook_router
from detector.webhook_worker import run_worker

DESCRIPTION = """
Detects anomalous physical-access badge events for a fictional campus, and
scores guard patrols from the same readers.

Security operations teams cannot read every swipe. This service stores the
log, applies rules an analyst can explain, and scores each occupant swipe
with an IsolationForest trained on per-badge features. Guard shifts are
scored separately: coverage, gaps, route order, and sensitive rooms, using
the doors the guard opened. Every alert has a severity, a score, and a
plain-language reason. Analysts can mark a false positive with a reason,
suppress a badge, door, or zone for a time window, and retrain. The forest
is fit on the earlier part of the log. The last week is a holdout.

The demo campus, badges, and labels are synthetic. Nothing here is deployed.
Planted labels are used only to compute precision and recall. They are not
model features. GET /metrics exposes Prometheus text for this process.
GET /model/drift compares recent swipes to the training window.
"""


def create_app() -> FastAPI:
    settings = get_settings()
    ensure_jwt_secret(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        _configure_logging(settings.log_level)
        if settings.seed_on_startup:
            with session_scope() as session:
                ensure_demo_data(session)
        worker_task: asyncio.Task[None] | None = None
        if settings.webhook_worker_in_process:
            worker_task = asyncio.create_task(run_worker())
        try:
            yield
        finally:
            if worker_task is not None:
                worker_task.cancel()
                with suppress(asyncio.CancelledError):
                    await worker_task

    app = FastAPI(
        title="Badge Log Anomaly Detector",
        version=__version__,
        summary="Anomaly detection for physical-access badge logs.",
        description=DESCRIPTION,
        lifespan=lifespan,
        openapi_tags=[
            {
                "name": "health",
                "description": "Process status and the Prometheus text endpoint. No API key.",
            },
            {
                "name": "auth",
                "description": "Issue a short-lived JWT for a synthetic demo user.",
            },
            {"name": "events", "description": "Ingest badge swipes as JSON or CSV."},
            {
                "name": "alerts",
                "description": (
                    "Review alerts, record analyst decisions, and request a "
                    "read-only investigation summary."
                ),
            },
            {"name": "badges", "description": "Per-badge activity profile."},
            {
                "name": "model",
                "description": (
                    "Train IsolationForest, read precision and recall, "
                    "compare PSI drift, and list model versions."
                ),
            },
            {
                "name": "suppressions",
                "description": "Time-bounded rules that flag alerts without deleting them.",
            },
            {
                "name": "patrols",
                "description": "Routes and per-shift patrol quality from badge readers.",
            },
            {
                "name": "webhooks",
                "description": (
                    "Alert webhook targets, signed delivery, replay, and SLA escalation."
                ),
            },
        ],
    )
    app.include_router(public_router)
    app.include_router(auth_router)
    app.include_router(private_router)
    app.include_router(webhook_router)
    app.state.rate_limiter = limiter_from_settings(settings)
    install_http_metrics(app)
    configure_tracing(settings.otel_service_name)
    instrument_fastapi(app)
    instrument_httpx()
    return app


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


app = create_app()
