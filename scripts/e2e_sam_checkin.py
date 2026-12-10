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
DEMO_USERNAME = "guard"
DEMO_PASSWORD = "Demo#Access1"


def main() -> None:
    sam = os.environ.get("SAM_URL", "http://localhost:8080").rstrip("/")
    detector = os.environ.get("DETECTOR_URL", "http://localhost:8000").rstrip("/")
    api_key = os.environ.get("API_KEY", "demo-api-key")
    timeout = float(os.environ.get("CHECKIN_TIMEOUT_SECONDS", "180"))
    _wait_until(f"{sam}/actuator/health", None, timeout, want=200)
    token = _login(sam)
    person_id = _check_in(sam, token)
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
            return
        time.sleep(1)
    raise SystemExit(
        f"Badge {badge_id} did not appear on the detector within {timeout:.0f}s. "
        "The outbox relay publishes about once a second after the check-in commits."
    )


def _login(sam: str) -> str:
    status, body = _request(
        "POST",
        f"{sam}/api/v1/auth/login",
        payload={"username": DEMO_USERNAME, "password": DEMO_PASSWORD},
    )
    if status != 200 or not isinstance(body, dict) or not body.get("accessToken"):
        raise SystemExit(f"SAM login failed ({status})")
    return str(body["accessToken"])


def _check_in(sam: str, token: str) -> int:
    status, body = _request(
        "POST",
        f"{sam}/api/v1/gates/check-in",
        token=token,
        payload={
            "permitReference": PERMIT_REFERENCE,
            "gateName": GATE_NAME,
            "zoneId": ZONE_ID,
        },
    )
    if status != 200 or not isinstance(body, dict):
        raise SystemExit(f"SAM check-in failed ({status})")
    event = body.get("event") or {}
    person_id = event.get("personId")
    if person_id is None:
        raise SystemExit("SAM check-in response has no personId")
    print(
        f"SAM {body.get('outcome')} permit {PERMIT_REFERENCE} "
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
