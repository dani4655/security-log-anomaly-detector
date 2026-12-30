"""Webhook targets, HMAC signatures, SSRF checks, and transactional enqueue.

New non-suppressed alerts enqueue `alert.created` rows in the same database
transaction that stored the alert. Secrets stay in the database and are masked
on every read after creation.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
from datetime import UTC, datetime
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from detector.config import get_settings
from detector.models import Alert, WebhookDelivery, WebhookTarget
from detector.site import SEVERITY_RANK, as_utc
from detector.tracing import current_traceparent, current_tracestate

EVENT_CREATED = "alert.created"
EVENT_ESCALATED = "alert.escalated"
SIGNATURE_HEADER = "X-Detector-Signature"
TIMESTAMP_HEADER = "X-Detector-Timestamp"
DELIVERY_HEADER = "X-Detector-Delivery-Id"
MASKED_SECRET = "********"


class WebhookUrlError(ValueError):
    """The target URL is not allowed."""


def utcnow() -> datetime:
    return datetime.now(UTC)


def encode_payload(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str).encode()


def sign_payload(secret: str, timestamp: int, body: bytes) -> str:
    message = f"{timestamp}.".encode() + body
    digest = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(
    secret: str,
    timestamp: int | str,
    body: bytes,
    signature: str,
    *,
    now: int | None = None,
    max_age_seconds: int | None = None,
) -> bool:
    """Return True when the HMAC matches and the timestamp is fresh.

    A tampered body or a stale timestamp returns False. Comparison is
    constant-time.
    """

    try:
        stamp = int(timestamp)
    except (TypeError, ValueError):
        return False
    moment = int(utcnow().timestamp()) if now is None else int(now)
    age_limit = (
        get_settings().webhook_signature_max_age_seconds
        if max_age_seconds is None
        else max_age_seconds
    )
    if abs(moment - stamp) > age_limit:
        return False
    expected = sign_payload(secret, stamp, body)
    if not isinstance(signature, str) or len(signature) != len(expected):
        return False
    return hmac.compare_digest(expected, signature)


def mask_secret(_secret: str) -> str:
    return MASKED_SECRET


def severity_meets(alert_severity: str, min_severity: str) -> bool:
    return SEVERITY_RANK.get(alert_severity, -1) >= SEVERITY_RANK.get(min_severity, 99)


def validate_webhook_url(url: str, *, allow_local: bool | None = None) -> str:
    """Allow only http(s) URLs whose resolved addresses are public.

    Loopback, private, and link-local addresses are rejected unless
    `webhook_allow_local_urls` is true, which tests use for a local receiver.
    """

    allowed_local = get_settings().webhook_allow_local_urls if allow_local is None else allow_local
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise WebhookUrlError("Webhook URL must use http or https")
    host = parsed.hostname
    if not host:
        raise WebhookUrlError("Webhook URL must include a host")
    if parsed.username or parsed.password:
        raise WebhookUrlError("Webhook URL must not include credentials")
    hostname = host.rstrip(".").lower()
    if hostname in {"localhost", "localhost.localdomain"} and not allowed_local:
        raise WebhookUrlError("Webhook URL host is not allowed")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        resolved = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise WebhookUrlError("Webhook URL host could not be resolved") from exc
    if not resolved:
        raise WebhookUrlError("Webhook URL host could not be resolved")
    for info in resolved:
        address = ipaddress.ip_address(info[4][0])
        if _blocked_address(address) and not allowed_local:
            raise WebhookUrlError("Webhook URL resolves to a blocked address")
    return url


def _blocked_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def alert_payload(alert: Alert, event_type: str) -> dict:
    return {
        "event_type": event_type,
        "alert": {
            "id": alert.id,
            "badge_id": alert.badge_id,
            "zone": alert.zone,
            "door_id": alert.door_id,
            "zone_sensitivity": alert.zone_sensitivity,
            "severity": alert.severity,
            "score": alert.score,
            "reasons": list(alert.reasons or []),
            "detectors": list(alert.detectors or []),
            "event_ids": [int(event_id) for event_id in (alert.event_ids or [])],
            "occurred_at": as_utc(alert.occurred_at).isoformat(),
            "status": alert.status,
            "suppressed": bool(alert.suppressed),
            "escalated_at": (
                None if alert.escalated_at is None else as_utc(alert.escalated_at).isoformat()
            ),
            "created_at": as_utc(alert.created_at).isoformat(),
        },
    }


def enqueue_created_alerts(session: Session, alerts: list[Alert]) -> int:
    """Enqueue primary-target deliveries for newly stored, non-suppressed alerts."""

    pending = [alert for alert in alerts if not alert.suppressed]
    if not pending:
        return 0
    targets = list(
        session.scalars(
            select(WebhookTarget).where(
                WebhookTarget.enabled.is_(True),
                WebhookTarget.tier == "primary",
            )
        )
    )
    return _enqueue(session, pending, targets, EVENT_CREATED)


def enqueue_escalated_alerts(session: Session, alerts: list[Alert]) -> int:
    """Enqueue escalation-target deliveries for alerts that just missed SLA."""

    if not alerts:
        return 0
    targets = list(
        session.scalars(
            select(WebhookTarget).where(
                WebhookTarget.enabled.is_(True),
                WebhookTarget.tier == "escalation",
            )
        )
    )
    return _enqueue(session, alerts, targets, EVENT_ESCALATED)


def _enqueue(
    session: Session,
    alerts: list[Alert],
    targets: list[WebhookTarget],
    event_type: str,
) -> int:
    if not targets:
        return 0
    settings = get_settings()
    now = utcnow()
    created = 0
    existing = {
        (row.alert_id, row.target_id, row.event_type)
        for row in session.scalars(
            select(WebhookDelivery).where(
                WebhookDelivery.alert_id.in_([alert.id for alert in alerts]),
                WebhookDelivery.event_type == event_type,
            )
        )
    }
    for alert in alerts:
        for target in targets:
            if not severity_meets(alert.severity, target.min_severity):
                continue
            key = (alert.id, target.id, event_type)
            if key in existing:
                continue
            session.add(
                WebhookDelivery(
                    alert_id=alert.id,
                    target_id=target.id,
                    event_type=event_type,
                    payload_json=alert_payload(alert, event_type),
                    status="pending",
                    attempts=0,
                    max_attempts=settings.webhook_max_attempts,
                    next_attempt_at=now,
                    created_at=now,
                    traceparent=current_traceparent(),
                    tracestate=current_tracestate(),
                )
            )
            existing.add(key)
            created += 1
    if created:
        session.flush()
    return created
