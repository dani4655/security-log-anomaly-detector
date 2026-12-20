"""Webhook signing, enqueue, delivery, escalation, and SSRF checks."""

from __future__ import annotations

import os
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from detector.config import get_settings
from detector.db import Base, reset_engine, session_scope
from detector.models import Alert, WebhookDelivery, WebhookTarget
from detector.services.webhook_dispatch import claim_due_deliveries
from detector.services.webhooks import encode_payload, sign_payload, verify_signature

SECRET = "glassmere-hook-secret"


class _Receiver(BaseHTTPRequestHandler):
    statuses: list[int] = [200]
    calls: list[dict] = []

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        status = self.statuses.pop(0) if self.statuses else 200
        self.calls.append(
            {
                "path": self.path,
                "body": body,
                "headers": {key: value for key, value in self.headers.items()},
                "status": status,
            }
        )
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


@pytest.fixture
def receiver():
    _Receiver.statuses = [200]
    _Receiver.calls = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield {"url": f"http://{host}:{port}/hooks", "calls": _Receiver.calls, "state": _Receiver}
    finally:
        server.shutdown()
        thread.join(timeout=2)


@pytest.fixture
def webhook_client(client, monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOW_LOCAL_URLS", "true")
    monkeypatch.setenv("WEBHOOK_BACKOFF_BASE_SECONDS", "0")
    monkeypatch.setenv("WEBHOOK_BACKOFF_MAX_SECONDS", "0")
    monkeypatch.setenv("WEBHOOK_MAX_ATTEMPTS", "3")
    get_settings.cache_clear()
    return client


def _off_hours(**overrides) -> dict:
    body = {
        "badge_id": "EMP-140",
        "person_type": "employee",
        "door_id": "HC-C1",
        "zone": "Isolation Suite",
        "zone_sensitivity": "critical",
        "occurred_at": "2026-01-21T08:14:00Z",
        "result": "granted",
    }
    body.update(overrides)
    return body


def _create_target(client, headers, url: str, **overrides) -> dict:
    payload = {
        "name": "soc-primary",
        "url": url,
        "secret": SECRET,
        "min_severity": "high",
        "tier": "primary",
        "enabled": True,
    }
    payload.update(overrides)
    response = client.post("/webhooks", json=payload, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


def test_hmac_helper_accepts_valid_and_rejects_tamper_and_stale():
    body = encode_payload({"event_type": "alert.created", "alert": {"id": 7}})
    timestamp = 1_700_000_000
    signature = sign_payload(SECRET, timestamp, body)
    assert verify_signature(SECRET, timestamp, body, signature, now=timestamp, max_age_seconds=300)
    tampered = encode_payload({"event_type": "alert.created", "alert": {"id": 8}})
    assert not verify_signature(
        SECRET, timestamp, tampered, signature, now=timestamp, max_age_seconds=300
    )
    assert not verify_signature(
        SECRET, timestamp, body, signature, now=timestamp + 301, max_age_seconds=300
    )


def test_ssrf_rejection(client, auth_headers):
    blocked = client.post(
        "/webhooks",
        json={
            "name": "loopback",
            "url": "http://127.0.0.1:9/hooks",
            "secret": SECRET,
            "min_severity": "low",
            "tier": "primary",
        },
        headers=auth_headers,
    )
    assert blocked.status_code == 422
    private = client.post(
        "/webhooks",
        json={
            "name": "private",
            "url": "http://10.0.0.8/hooks",
            "secret": SECRET,
            "min_severity": "low",
            "tier": "primary",
        },
        headers=auth_headers,
    )
    assert private.status_code == 422
    link_local = client.post(
        "/webhooks",
        json={
            "name": "metadata",
            "url": "http://169.254.169.254/latest",
            "secret": SECRET,
            "min_severity": "low",
            "tier": "primary",
        },
        headers=auth_headers,
    )
    assert link_local.status_code == 422
    scheme = client.post(
        "/webhooks",
        json={
            "name": "file",
            "url": "file:///etc/passwd",
            "secret": SECRET,
            "min_severity": "low",
            "tier": "primary",
        },
        headers=auth_headers,
    )
    assert scheme.status_code == 422


def test_secret_masking(webhook_client, auth_headers, receiver):
    created = _create_target(webhook_client, auth_headers, receiver["url"])
    assert created["secret"] == SECRET
    listed = webhook_client.get("/webhooks", headers=auth_headers)
    assert listed.status_code == 200
    assert listed.json()[0]["secret"] == "********"
    assert SECRET not in listed.text
    patched = webhook_client.patch(
        f"/webhooks/{created['id']}",
        json={"name": "soc-primary-renamed"},
        headers=auth_headers,
    )
    assert patched.status_code == 200
    assert patched.json()["secret"] == "********"
    assert patched.json()["name"] == "soc-primary-renamed"


def test_transactional_enqueue_on_ingest(webhook_client, auth_headers, receiver):
    target = _create_target(webhook_client, auth_headers, receiver["url"], min_severity="high")
    created = webhook_client.post("/events", json=_off_hours(), headers=auth_headers)
    assert created.status_code == 201
    assert created.json()["alerts_created"] == 1
    deliveries = webhook_client.get("/webhooks/deliveries", headers=auth_headers).json()
    assert len(deliveries) == 1
    row = deliveries[0]
    assert row["target_id"] == target["id"]
    assert row["event_type"] == "alert.created"
    assert row["status"] == "pending"
    assert row["payload_json"]["alert"]["severity"] == "critical"

    low = _create_target(
        webhook_client,
        auth_headers,
        receiver["url"],
        name="low-only-skipped",
        min_severity="critical",
        tier="escalation",
    )
    again = webhook_client.get(
        "/webhooks/deliveries", params={"target_id": low["id"]}, headers=auth_headers
    )
    assert again.json() == []


def test_suppressed_alert_is_not_enqueued(webhook_client, auth_headers, receiver):
    _create_target(webhook_client, auth_headers, receiver["url"], min_severity="low")
    rule = webhook_client.post(
        "/suppressions",
        json={
            "badge_id": "EMP-140",
            "starts_at": "2026-01-21T00:00:00Z",
            "ends_at": "2026-01-22T00:00:00Z",
            "expires_at": "2030-01-01T00:00:00Z",
            "created_by": "analyst-1",
        },
        headers=auth_headers,
    )
    assert rule.status_code == 201
    created = webhook_client.post("/events", json=_off_hours(), headers=auth_headers)
    assert created.status_code == 201
    assert created.json()["alerts_created"] == 1
    deliveries = webhook_client.get("/webhooks/deliveries", headers=auth_headers).json()
    assert deliveries == []


def test_transient_503_then_200(webhook_client, auth_headers, receiver):
    receiver["state"].statuses = [503, 200]
    _create_target(webhook_client, auth_headers, receiver["url"])
    webhook_client.post("/events", json=_off_hours(), headers=auth_headers)
    first = webhook_client.post("/webhooks/dispatch-once", headers=auth_headers)
    assert first.status_code == 200
    assert first.json() == {"claimed": 1, "delivered": 0, "retried": 1, "dead_lettered": 0}
    pending = webhook_client.get(
        "/webhooks/deliveries", params={"status": "pending"}, headers=auth_headers
    ).json()
    assert pending[0]["attempts"] == 1
    assert pending[0]["last_http_status"] == 503
    second = webhook_client.post("/webhooks/dispatch-once", headers=auth_headers)
    assert second.json() == {"claimed": 1, "delivered": 1, "retried": 0, "dead_lettered": 0}
    delivered = webhook_client.get(
        "/webhooks/deliveries", params={"status": "delivered"}, headers=auth_headers
    ).json()
    assert delivered[0]["attempts"] == 2
    assert delivered[0]["last_http_status"] == 200
    call = receiver["calls"][-1]
    body = call["body"]
    headers = {key.lower(): value for key, value in call["headers"].items()}
    assert verify_signature(
        SECRET,
        headers["x-detector-timestamp"],
        body,
        headers["x-detector-signature"],
    )
    assert headers["x-detector-delivery-id"] == str(delivered[0]["id"])
    print(
        "retry_test first=503 attempts=1 second=200 status=delivered "
        f"http_calls={len(receiver['calls'])}"
    )


def test_permanent_failure_dead_letter_replay_delivered(webhook_client, auth_headers, receiver):
    receiver["state"].statuses = [400, 200]
    _create_target(webhook_client, auth_headers, receiver["url"])
    webhook_client.post("/events", json=_off_hours(), headers=auth_headers)
    failed = webhook_client.post("/webhooks/dispatch-once", headers=auth_headers)
    assert failed.json()["dead_lettered"] == 1
    dead = webhook_client.get(
        "/webhooks/deliveries", params={"status": "dead_letter"}, headers=auth_headers
    ).json()
    assert len(dead) == 1
    replayed = webhook_client.post(
        f"/webhooks/deliveries/{dead[0]['id']}/replay", headers=auth_headers
    )
    assert replayed.status_code == 200
    assert replayed.json()["status"] == "pending"
    assert replayed.json()["attempts"] == 0
    done = webhook_client.post("/webhooks/dispatch-once", headers=auth_headers)
    assert done.json()["delivered"] == 1
    delivered = webhook_client.get(
        "/webhooks/deliveries", params={"status": "delivered"}, headers=auth_headers
    ).json()
    assert delivered[0]["id"] == dead[0]["id"]
    print(
        "dead_letter_replay first=400 status=dead_letter "
        f"replay_attempts=0 final={delivered[0]['status']}"
    )


def test_idempotent_escalation_skips_reviewed_alerts(webhook_client, auth_headers, receiver):
    escalation = _create_target(
        webhook_client,
        auth_headers,
        receiver["url"],
        name="soc-escalation",
        tier="escalation",
        min_severity="high",
    )
    webhook_client.post("/events", json=_off_hours(badge_id="EMP-201"), headers=auth_headers)
    webhook_client.post(
        "/events",
        json=_off_hours(badge_id="EMP-202", occurred_at="2026-01-21T08:20:00Z"),
        headers=auth_headers,
    )
    webhook_client.post(
        "/events",
        json=_off_hours(badge_id="EMP-203", occurred_at="2026-01-21T08:25:00Z"),
        headers=auth_headers,
    )
    alerts = webhook_client.get("/alerts", headers=auth_headers).json()["items"]
    assert len(alerts) == 3
    by_badge = {item["badge_id"]: item for item in alerts}
    webhook_client.patch(
        f"/alerts/{by_badge['EMP-202']['id']}",
        json={"status": "acknowledged", "note": "on site"},
        headers=auth_headers,
    )
    webhook_client.patch(
        f"/alerts/{by_badge['EMP-203']['id']}",
        json={"status": "false_positive", "note": "drill", "feedback_reason": "tailgating_drill"},
        headers=auth_headers,
    )
    stale = datetime.now(UTC) - timedelta(minutes=20)
    with session_scope() as session:
        for alert in session.scalars(select(Alert)):
            alert.created_at = stale
    first = webhook_client.post("/webhooks/escalate-once", headers=auth_headers)
    assert first.status_code == 200
    assert first.json()["escalated"] == 1
    assert first.json()["deliveries_enqueued"] == 1
    second = webhook_client.post("/webhooks/escalate-once", headers=auth_headers)
    assert second.json() == {"escalated": 0, "deliveries_enqueued": 0}
    deliveries = webhook_client.get(
        "/webhooks/deliveries",
        params={"target_id": escalation["id"], "alert_id": by_badge["EMP-201"]["id"]},
        headers=auth_headers,
    ).json()
    assert len(deliveries) == 1
    assert deliveries[0]["event_type"] == "alert.escalated"
    open_alert = webhook_client.get(f"/alerts/{by_badge['EMP-201']['id']}", headers=auth_headers)
    assert open_alert.json()["escalated_at"] is not None
    acked = webhook_client.get(f"/alerts/{by_badge['EMP-202']['id']}", headers=auth_headers)
    assert acked.json()["escalated_at"] is None
    marked = webhook_client.get(f"/alerts/{by_badge['EMP-203']['id']}", headers=auth_headers)
    assert marked.json()["escalated_at"] is None
    print(
        "escalation_test first_escalated=1 first_enqueued=1 "
        "second_escalated=0 skipped_acknowledged=1 skipped_false_positive=1"
    )


def _postgres_url() -> str | None:
    return os.environ.get("WEBHOOK_TEST_DATABASE_URL") or os.environ.get("TEST_DATABASE_URL")


@pytest.mark.skipif(_postgres_url() is None, reason="PostgreSQL URL is not configured")
def test_skip_locked_concurrent_claim_has_no_duplicate_delivery(monkeypatch):
    url = _postgres_url()
    assert url is not None
    monkeypatch.setenv("DATABASE_URL", url)
    get_settings.cache_clear()
    reset_engine()
    engine = create_engine(url)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    now = datetime.now(UTC)
    with factory() as session:
        alert = Alert(
            fingerprint="webhook-concurrency-alert",
            badge_id="EMP-301",
            zone="Isolation Suite",
            door_id="HC-C1",
            zone_sensitivity="critical",
            severity="critical",
            score=0.9,
            reasons=["synthetic"],
            detectors=["off_hours_sensitive"],
            event_ids=[1],
            occurred_at=now,
            status="open",
        )
        session.add(alert)
        session.flush()
        target = WebhookTarget(
            name="soc-primary",
            url="https://hooks.glassmere.example/soc",
            secret=SECRET,
            min_severity="low",
            tier="primary",
            enabled=True,
        )
        session.add(target)
        session.flush()
        extras = []
        for badge in ("EMP-302", "EMP-303", "EMP-304"):
            extra = Alert(
                fingerprint=f"webhook-concurrency-{badge}",
                badge_id=badge,
                zone="Isolation Suite",
                door_id="HC-C1",
                zone_sensitivity="critical",
                severity="critical",
                score=0.9,
                reasons=["synthetic"],
                detectors=["off_hours_sensitive"],
                event_ids=[1],
                occurred_at=now,
                status="open",
            )
            session.add(extra)
            extras.append(extra)
        session.flush()
        alerts = [alert, *extras]
        for item in alerts:
            session.add(
                WebhookDelivery(
                    alert_id=item.id,
                    target_id=target.id,
                    event_type="alert.created",
                    payload_json={"alert_id": item.id},
                    status="pending",
                    attempts=0,
                    max_attempts=3,
                    next_attempt_at=now,
                )
            )
        session.commit()
        delivery_ids = list(session.scalars(select(WebhookDelivery.id)))

    session_a = factory()
    session_b = factory()
    try:
        claimed_a = claim_due_deliveries(session_a, limit=2, now=now)
        claimed_b = claim_due_deliveries(session_b, limit=4, now=now)
        ids_a = {row.id for row in claimed_a}
        ids_b = {row.id for row in claimed_b}
        overlap = ids_a & ids_b
        assert len(ids_a) == 2
        assert len(ids_b) == 2
        assert overlap == set()
        assert ids_a | ids_b == set(delivery_ids)
        print(
            "concurrency_test "
            f"session_a={sorted(ids_a)} session_b={sorted(ids_b)} overlap={sorted(overlap)}"
        )
        session_a.commit()
        session_b.commit()
    finally:
        session_a.close()
        session_b.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
        reset_engine()
        get_settings.cache_clear()
