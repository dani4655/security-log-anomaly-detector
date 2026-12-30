"""Claim due webhook deliveries and POST them with HMAC signatures.

Due pending rows are claimed with `SELECT ... FOR UPDATE SKIP LOCKED` on
PostgreSQL so two workers do not send the same row. Network errors, HTTP 429,
and 5xx retry with capped exponential backoff. Other 4xx responses, and
exhausted attempts, move the row to `dead_letter`.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.config import get_settings
from detector.db import get_session_factory
from detector.models import WebhookDelivery, WebhookTarget
from detector.services.prometheus_metrics import (
    WEBHOOK_DELIVERIES,
    WEBHOOK_DELIVERY_DURATION,
)
from detector.services.webhooks import (
    DELIVERY_HEADER,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    WebhookUrlError,
    encode_payload,
    sign_payload,
    utcnow,
    validate_webhook_url,
)
from detector.tracing import webhook_span

RETRYABLE_STATUSES = {429}


def claim_due_deliveries(
    session: Session, *, limit: int | None = None, now: datetime | None = None
) -> list[WebhookDelivery]:
    """Lock due pending rows. Caller keeps the transaction open."""

    settings = get_settings()
    moment = now or utcnow()
    batch = settings.webhook_dispatch_batch_size if limit is None else limit
    stmt = (
        select(WebhookDelivery)
        .where(
            WebhookDelivery.status == "pending",
            WebhookDelivery.next_attempt_at <= moment,
        )
        .order_by(WebhookDelivery.next_attempt_at, WebhookDelivery.id)
        .limit(batch)
    )
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    else:
        stmt = stmt.with_for_update()
    return list(session.scalars(stmt))


def backoff_seconds(attempts: int) -> float:
    settings = get_settings()
    delay = settings.webhook_backoff_base_seconds * (2 ** max(0, attempts - 1))
    return min(settings.webhook_backoff_max_seconds, delay)


async def dispatch_once(*, limit: int | None = None) -> dict[str, int]:
    """Claim due rows, POST each one, and persist the outcome."""

    factory = get_session_factory()
    session = factory()
    summary = {"claimed": 0, "delivered": 0, "retried": 0, "dead_lettered": 0}
    try:
        rows = claim_due_deliveries(session, limit=limit)
        summary["claimed"] = len(rows)
        timeout = get_settings().webhook_http_timeout_seconds
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            for row in rows:
                outcome = await _deliver_row(session, client, row)
                summary[outcome] += 1
        session.commit()
        return summary
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


async def _deliver_row(session: Session, client: httpx.AsyncClient, row: WebhookDelivery) -> str:
    with webhook_span(row.traceparent, row.tracestate):
        return await _deliver_row_in_span(session, client, row)


async def _deliver_row_in_span(
    session: Session, client: httpx.AsyncClient, row: WebhookDelivery
) -> str:
    target = session.get(WebhookTarget, row.target_id)
    started = time.perf_counter()
    now = utcnow()
    if target is None or not target.enabled:
        _dead_letter(row, now, error="target missing or disabled")
        _observe(row, started)
        return "dead_lettered"
    try:
        validate_webhook_url(target.url)
    except WebhookUrlError as exc:
        _dead_letter(row, now, error=str(exc))
        _observe(row, started)
        return "dead_lettered"

    body = encode_payload(dict(row.payload_json or {}))
    timestamp = int(now.timestamp())
    headers = {
        "Content-Type": "application/json",
        TIMESTAMP_HEADER: str(timestamp),
        SIGNATURE_HEADER: sign_payload(target.secret, timestamp, body),
        DELIVERY_HEADER: str(row.id),
    }
    http_status: int | None = None
    error: str | None = None
    try:
        response = await client.post(target.url, content=body, headers=headers)
        http_status = response.status_code
        if 200 <= response.status_code < 300:
            row.status = "delivered"
            row.attempts = row.attempts + 1
            row.last_http_status = http_status
            row.last_error = None
            row.delivered_at = now
            row.next_attempt_at = now
            _observe(row, started)
            return "delivered"
        error = f"HTTP {response.status_code}"
        retryable = response.status_code in RETRYABLE_STATUSES or response.status_code >= 500
    except httpx.HTTPError as exc:
        error = str(exc)[:500]
        retryable = True

    row.attempts = row.attempts + 1
    row.last_http_status = http_status
    row.last_error = error
    if (not retryable) or row.attempts >= row.max_attempts:
        _dead_letter(row, now, error=error, http_status=http_status, already_counted=True)
        _observe(row, started)
        return "dead_lettered"
    row.status = "pending"
    row.next_attempt_at = now + timedelta(seconds=backoff_seconds(row.attempts))
    _observe(row, started)
    return "retried"


def _dead_letter(
    row: WebhookDelivery,
    now: datetime,
    *,
    error: str | None,
    http_status: int | None = None,
    already_counted: bool = False,
) -> None:
    if not already_counted:
        row.attempts = row.attempts + 1
    row.status = "dead_letter"
    row.last_error = error
    if http_status is not None:
        row.last_http_status = http_status
    row.next_attempt_at = now
    row.delivered_at = None


def _observe(row: WebhookDelivery, started: float) -> None:
    WEBHOOK_DELIVERIES.labels(status=row.status, event_type=row.event_type).inc()
    WEBHOOK_DELIVERY_DURATION.observe(time.perf_counter() - started)


def replay_delivery(session: Session, delivery_id: int) -> WebhookDelivery | None:
    row = session.get(WebhookDelivery, delivery_id)
    if row is None:
        return None
    if row.status != "dead_letter":
        raise ValueError("Only a dead-letter delivery can be replayed")
    now = utcnow()
    row.status = "pending"
    row.attempts = 0
    row.next_attempt_at = now
    row.last_error = None
    row.delivered_at = None
    session.flush()
    return row
