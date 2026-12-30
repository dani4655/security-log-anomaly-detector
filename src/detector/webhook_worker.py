"""Deliver pending alert webhooks and run the SLA escalation sweep.

Run with `python -m detector.webhook_worker`. The API process starts this loop
only when `WEBHOOK_WORKER_IN_PROCESS=true`. The default is off.
"""

from __future__ import annotations

import asyncio
import logging
import time

from sqlalchemy import create_engine, text

from detector.config import get_settings
from detector.db import session_scope
from detector.services.escalation import escalate_due_alerts
from detector.services.webhook_dispatch import dispatch_once
from detector.tracing import configure_tracing, instrument_httpx

logger = logging.getLogger(__name__)


def main() -> None:
    settings = get_settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    configure_tracing("security-log-anomaly-detector-webhook")
    instrument_httpx()
    wait_for_database()
    _migrate()
    asyncio.run(run_worker())


async def run_worker(*, max_seconds: float | None = None) -> None:
    settings = get_settings()
    deadline = None if max_seconds is None else time.monotonic() + max_seconds
    logger.info(
        "webhook worker started poll=%.1fs timeout=%.1fs",
        settings.webhook_worker_poll_seconds,
        settings.webhook_http_timeout_seconds,
    )
    while deadline is None or time.monotonic() < deadline:
        try:
            with session_scope() as session:
                escalated = escalate_due_alerts(session)
            dispatched = await dispatch_once()
            if escalated["escalated"] or dispatched["claimed"]:
                logger.info("escalation=%s dispatch=%s", escalated, dispatched)
        except Exception:
            logger.exception("webhook worker pass failed")
        await asyncio.sleep(settings.webhook_worker_poll_seconds)


def wait_for_database() -> None:
    settings = get_settings()
    engine = create_engine(settings.database_url, pool_pre_ping=True)
    last: Exception | None = None
    try:
        for attempt in range(30):
            try:
                with engine.connect() as connection:
                    connection.execute(text("SELECT 1"))
                logger.info("database is ready")
                return
            except Exception as exc:
                last = exc
                logger.info("database not ready (%s/30): %s", attempt + 1, exc)
                time.sleep(1)
    finally:
        engine.dispose()
    raise SystemExit(f"database not reachable: {last}")


def _migrate() -> None:
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    ini = Path("alembic.ini")
    if not ini.is_file():
        raise SystemExit("alembic.ini not found; run the worker from the repository root")
    logger.info("running migrations")
    command.upgrade(Config(str(ini)), "head")


if __name__ == "__main__":
    main()
