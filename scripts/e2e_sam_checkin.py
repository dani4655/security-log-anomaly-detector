"""Check in through site-access-manager and show the swipe on the detector.

The permit and zone id come from SAM's demo seed (V1000): PRM-2026-10004 is
approved for zone 2, which is PRODUCTION, and the gate name is Gate A. This
process does not publish Kafka records itself. SAM's outbox relay does.

Nothing here is a live site. The script prints the person id, not a name.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

PERMIT_REFERENCE = "PRM-2026-10004"
GATE_NAME = "Gate A"
ZONE_ID = 2
TRACE_PERMIT_REFERENCE = "PRM-2026-10001"
TRACE_ZONE_ID = 3
TRACE_PERSON_ID = 4
SITE_ID = 1
DEMO_USERNAME = "guard"
DEMO_PASSWORD = "Demo#Access1"


def main() -> None:
    sam = os.environ.get("SAM_URL", "http://localhost:8080").rstrip("/")
    detector = os.environ.get("DETECTOR_URL", "http://localhost:8000").rstrip("/")
    api_key = os.environ.get("API_KEY", "demo-api-key")
    timeout = float(os.environ.get("CHECKIN_TIMEOUT_SECONDS", "180"))
    _wait_until(f"{sam}/actuator/health", None, timeout, want=200)
    token = _login(sam)
    traced = bool(os.environ.get("JAEGER_QUERY_URL", "").strip())
    if traced:
        _register_webhook(detector, api_key)
    person_id = _check_in(sam, token, traced=traced)
    badge_id = str(person_id)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = _request(
            "GET",
            f"{detector}/badges/{badge_id}/profile",
            api_key=api_key,
        )
        if status == 200 and isinstance(body, dict) and int(body.get("event_count", 0)) >= 1:
            zones = [item.get("zone") for item in body.get("zones", [])]
            print(
                f"Detector stored badge {badge_id}: events={body.get('event_count')} zones={zones}",
                flush=True,
            )
            print(json.dumps(body, indent=2))
            _trace_follow_up(detector, api_key, badge_id)
            return
        time.sleep(1)
    raise SystemExit(
        f"Badge {badge_id} did not appear on the detector within {timeout:.0f}s. "
        "The outbox relay publishes about once a second after the check-in commits."
    )


def _trace_follow_up(detector: str, api_key: str, badge_id: str) -> None:
    jaeger = os.environ.get("JAEGER_QUERY_URL", "").rstrip("/")
    if not jaeger:
        return
    _wait_for_alert(detector, api_key, badge_id)
    _wait_for_delivery(detector, api_key)
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
    from jaeger_trace import REQUIRED_SPANS, assert_trace_spans

    trace = assert_trace_spans(
        jaeger,
        required_services=(
            "site-access-manager",
            "security-log-anomaly-detector-consumer",
            "security-log-anomaly-detector-webhook",
        ),
        required_spans=REQUIRED_SPANS,
        operation="http post /api/v1/gates/check-in",
    )
    print(json.dumps(trace, indent=2), flush=True)


def _register_webhook(detector: str, api_key: str) -> None:
    status, _body = _request(
        "POST",
        f"{detector}/webhooks",
        api_key=api_key,
        payload={
            "name": "e2e-sink",
            "url": os.environ.get("WEBHOOK_SINK_URL", "http://webhook-sink:8099/alerts"),
            "secret": "glassmere-e2e-hook",
            "min_severity": "low",
            "tier": "primary",
        },
    )
    if status not in {200, 201}:
        print(f"webhook register returned {status}", flush=True)


def _wait_for_alert(detector: str, api_key: str, badge_id: str) -> None:
    timeout = float(os.environ.get("CHECKIN_TIMEOUT_SECONDS", "180"))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = _request(
            "GET",
            f"{detector}/alerts?badge_id={badge_id}&limit=20",
            api_key=api_key,
        )
        if status == 200 and isinstance(body, dict) and body.get("items"):
            print(json.dumps(body["items"][0], indent=2), flush=True)
            return
        time.sleep(1)
    print(f"no alert for badge {badge_id} within {timeout:.0f}s", flush=True)


def _wait_for_delivery(detector: str, api_key: str) -> None:
    timeout = float(os.environ.get("CHECKIN_TIMEOUT_SECONDS", "180"))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = _request(
            "GET",
            f"{detector}/webhooks/deliveries?status=delivered",
            api_key=api_key,
        )
        items = body if isinstance(body, list) else None
        if items is None and isinstance(body, dict):
            items = body.get("items")
        if status == 200 and items:
            print("webhook delivered", flush=True)
            return
        time.sleep(1)
    print("webhook delivery was not observed", flush=True)


def _login(sam: str) -> str:
    status, body = _request(
        "POST",
        f"{sam}/api/v1/auth/login",
        payload={"username": DEMO_USERNAME, "password": DEMO_PASSWORD},
    )
    if status != 200 or not isinstance(body, dict) or not body.get("accessToken"):
        raise SystemExit(f"SAM login failed ({status})")
    return str(body["accessToken"])


def _check_in(sam: str, token: str, *, traced: bool) -> int:
    permit = TRACE_PERMIT_REFERENCE if traced else PERMIT_REFERENCE
    zone_id = TRACE_ZONE_ID if traced else ZONE_ID
    if traced:
        _request(
            "POST",
            f"{sam}/api/v1/gates/check-out",
            token=token,
            payload={"personId": TRACE_PERSON_ID, "siteId": SITE_ID, "gateName": GATE_NAME},
        )
    status, body = _request(
        "POST",
        f"{sam}/api/v1/gates/check-in",
        token=token,
        payload={
            "permitReference": permit,
            "gateName": GATE_NAME,
            "zoneId": zone_id,
        },
    )
    if status != 200 or not isinstance(body, dict):
        raise SystemExit(f"SAM check-in failed ({status})")
    event = body.get("event") or {}
    person_id = event.get("personId")
    if person_id is None:
        raise SystemExit("SAM check-in response has no personId")
    print(
        f"SAM {body.get('outcome')} permit {permit} "
        f"gate={event.get('gateName')} zone={event.get('zoneCode')} person={person_id}",
        flush=True,
    )
    return int(person_id)


def _wait_until(url: str, api_key: str | None, timeout: float, want: int) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, _body = _request("GET", url, api_key=api_key)
        if status == want:
            return
        time.sleep(2)
    raise SystemExit(f"{url} did not return {want} within {timeout:.0f}s")


def _request(
    method: str,
    url: str,
    *,
    api_key: str | None = None,
    token: str | None = None,
    payload: dict | None = None,
) -> tuple[int, object]:
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if api_key:
        headers["X-API-Key"] = api_key
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read().decode()
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}
    except urllib.error.URLError as exc:
        print(f"waiting for {url}: {exc.reason}", file=sys.stderr)
        return 0, {}


if __name__ == "__main__":
    main()
