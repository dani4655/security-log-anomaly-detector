"""Authenticated webhook target, delivery, dispatch, and escalation routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.auth import require_api_key
from detector.db import get_session, session_scope
from detector.models import WebhookDelivery, WebhookTarget
from detector.schemas import (
    DispatchOnceResponse,
    EscalateOnceResponse,
    WebhookCreate,
    WebhookCreated,
    WebhookDeliveryRead,
    WebhookRead,
    WebhookUpdate,
)
from detector.services.escalation import escalate_due_alerts
from detector.services.webhook_dispatch import dispatch_once, replay_delivery
from detector.services.webhooks import (
    WebhookUrlError,
    mask_secret,
    validate_webhook_url,
)
from detector.site import as_utc

router = APIRouter(dependencies=[Depends(require_api_key)], tags=["webhooks"])


@router.post(
    "/webhooks",
    response_model=WebhookCreated,
    status_code=status.HTTP_201_CREATED,
)
def create_webhook(body: WebhookCreate, session: Session = Depends(get_session)) -> WebhookCreated:
    """Register a receiver. The plaintext secret is returned only in this response."""

    _check_url(body.url)
    row = WebhookTarget(
        name=body.name,
        url=body.url,
        secret=body.secret,
        min_severity=body.min_severity,
        tier=body.tier,
        enabled=body.enabled,
    )
    session.add(row)
    session.flush()
    return _created(row)


@router.get("/webhooks", response_model=list[WebhookRead])
def list_webhooks(session: Session = Depends(get_session)) -> list[WebhookRead]:
    """List receivers. Secrets are masked."""

    rows = session.scalars(select(WebhookTarget).order_by(WebhookTarget.id)).all()
    return [_read(row) for row in rows]


@router.get("/webhooks/deliveries", response_model=list[WebhookDeliveryRead])
def list_deliveries(
    session: Session = Depends(get_session),
    delivery_status: str | None = Query(
        default=None, alias="status", pattern="^(pending|delivered|dead_letter)$"
    ),
    alert_id: int | None = None,
    target_id: int | None = None,
) -> list[WebhookDeliveryRead]:
    """List delivery rows. Filter by status, alert_id, or target_id."""

    stmt = select(WebhookDelivery).order_by(WebhookDelivery.id.desc())
    if delivery_status:
        stmt = stmt.where(WebhookDelivery.status == delivery_status)
    if alert_id is not None:
        stmt = stmt.where(WebhookDelivery.alert_id == alert_id)
    if target_id is not None:
        stmt = stmt.where(WebhookDelivery.target_id == target_id)
    return [_delivery_read(row) for row in session.scalars(stmt)]


@router.post("/webhooks/deliveries/{delivery_id}/replay", response_model=WebhookDeliveryRead)
def replay(delivery_id: int, session: Session = Depends(get_session)) -> WebhookDeliveryRead:
    """Move a dead-letter row back to pending with attempts reset."""

    try:
        row = replay_delivery(session, delivery_id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if row is None:
        raise HTTPException(status_code=404, detail="Delivery not found")
    return _delivery_read(row)


@router.post("/webhooks/dispatch-once", response_model=DispatchOnceResponse)
async def dispatch_once_route() -> DispatchOnceResponse:
    """Claim due pending deliveries and POST them once. Used by tests and operators."""

    summary = await dispatch_once()
    return DispatchOnceResponse.model_validate(summary)


@router.post("/webhooks/escalate-once", response_model=EscalateOnceResponse)
def escalate_once_route() -> EscalateOnceResponse:
    """Run one SLA sweep. Idempotent: an alert escalates at most once."""

    with session_scope() as session:
        summary = escalate_due_alerts(session)
    return EscalateOnceResponse.model_validate(summary)


@router.patch("/webhooks/{webhook_id}", response_model=WebhookRead)
def update_webhook(
    webhook_id: int, body: WebhookUpdate, session: Session = Depends(get_session)
) -> WebhookRead:
    """Update a receiver. A rotated secret is stored and still masked in the response."""

    row = session.get(WebhookTarget, webhook_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Webhook not found")
    if body.url is not None:
        _check_url(body.url)
        row.url = body.url
    if body.name is not None:
        row.name = body.name
    if body.secret is not None:
        row.secret = body.secret
    if body.min_severity is not None:
        row.min_severity = body.min_severity
    if body.tier is not None:
        row.tier = body.tier
    if body.enabled is not None:
        row.enabled = body.enabled
    session.flush()
    return _read(row)


@router.delete("/webhooks/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_webhook(webhook_id: int, session: Session = Depends(get_session)) -> None:
    """Delete a receiver and its delivery rows."""

    row = session.get(WebhookTarget, webhook_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Webhook not found")
    session.delete(row)
    session.flush()


def _check_url(url: str) -> None:
    try:
        validate_webhook_url(url)
    except WebhookUrlError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _created(row: WebhookTarget) -> WebhookCreated:
    return WebhookCreated(
        id=row.id,
        name=row.name,
        url=row.url,
        secret=row.secret,
        min_severity=row.min_severity,  # type: ignore[arg-type]
        tier=row.tier,  # type: ignore[arg-type]
        enabled=bool(row.enabled),
        created_at=as_utc(row.created_at),
    )


def _read(row: WebhookTarget) -> WebhookRead:
    return WebhookRead(
        id=row.id,
        name=row.name,
        url=row.url,
        secret=mask_secret(row.secret),
        min_severity=row.min_severity,  # type: ignore[arg-type]
        tier=row.tier,  # type: ignore[arg-type]
        enabled=bool(row.enabled),
        created_at=as_utc(row.created_at),
    )


def _delivery_read(row: WebhookDelivery) -> WebhookDeliveryRead:
    return WebhookDeliveryRead(
        id=row.id,
        alert_id=row.alert_id,
        target_id=row.target_id,
        event_type=row.event_type,  # type: ignore[arg-type]
        payload_json=dict(row.payload_json or {}),
        status=row.status,  # type: ignore[arg-type]
        attempts=row.attempts,
        max_attempts=row.max_attempts,
        next_attempt_at=as_utc(row.next_attempt_at),
        last_http_status=row.last_http_status,
        last_error=row.last_error,
        created_at=as_utc(row.created_at),
        delivered_at=None if row.delivered_at is None else as_utc(row.delivered_at),
    )
