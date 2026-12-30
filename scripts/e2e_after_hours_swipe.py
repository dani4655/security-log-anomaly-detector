"""Publish one contract-compliant after-hours swipe and print the detector alert.

The payload is schema version 1 from site-access-manager `docs/events.md`.
`readerId` and `siteZone` are the fictional Glassmere door the detector catalog
accepts, and `occurredAt` is 02:14 America/Chicago. A live site-access-manager
check-in uses that service's own zone codes and the server clock, so this
script is the path that shows the anomaly.

Nothing here is a live site. The person id `1042` is synthetic.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from detector.services.gate_events import (
    DEMO_BADGE_ID,
    DEMO_EVENT_ID,
    DEMO_OCCURRED_AT,
    EVENT_ID_HEADER,
    GATE_TOPIC,
    after_hours_demo_payload,
)


def main() -> None:
    asyncio.run(_run())


async def _run() -> None:
    bootstrap = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    base = os.environ.get("DETECTOR_URL", "http://localhost:8000").rstrip("/")
    api_key = os.environ.get("API_KEY", "demo-api-key")
    timeout = float(os.environ.get("SWIPE_TIMEOUT_SECONDS", "90"))
    payload = after_hours_demo_payload()
    await _publish(bootstrap, payload)
    print(
        f"Published {GATE_TOPIC} {DEMO_EVENT_ID} for person {DEMO_BADGE_ID} "
        f"at {payload['siteZone']} ({DEMO_OCCURRED_AT}).",
        flush=True,
    )
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = _get(f"{base}/alerts?badge_id={DEMO_BADGE_ID}&limit=20", api_key)
        if status == 200:
            items = body.get("items", []) if isinstance(body, dict) else []
            flagged = [
                item for item in items if "off_hours_sensitive" in (item.get("detectors") or [])
            ]
            if flagged:
                _print_metrics(base, api_key)
                print(json.dumps(flagged[0], indent=2))
                _assert_jaeger_if_configured(
                    required_services=("security-log-anomaly-detector-consumer",),
                    required_spans=("kafka.consume", "model.score"),
                    operation="kafka.consume",
                )
                return
        time.sleep(1)
    raise SystemExit(
        f"No off-hours alert for badge {DEMO_BADGE_ID} after {timeout:.0f}s. "
        "The consumer may still be joining the group."
    )


async def _publish(bootstrap: str, payload: dict) -> None:
    from aiokafka import AIOKafkaProducer

    producer = AIOKafkaProducer(bootstrap_servers=bootstrap, acks="all")
    await producer.start()
    try:
        headers = [(EVENT_ID_HEADER, DEMO_EVENT_ID.encode())]
        traceparent = os.environ.get("TRACEPARENT", "").strip()
        if traceparent:
            headers.append(("traceparent", traceparent.encode()))
        await producer.send_and_wait(
            GATE_TOPIC,
            value=json.dumps(payload).encode(),
            key=DEMO_BADGE_ID.encode(),
            headers=headers,
        )
    finally:
        await producer.stop()


def _print_metrics(base: str, api_key: str) -> None:
    status, body = _get(f"{base}/model/metrics", api_key)
    if status != 200 or not isinstance(body, dict):
        print(f"GET /model/metrics returned {status}", flush=True)
        return
    print(
        "Kafka counters:"
        f" consumed={body.get('kafka_consumed')}"
        f" deduped={body.get('kafka_deduped')}"
        f" dlq={body.get('kafka_dlq')}"
        f" lag={body.get('kafka_consumer_lag')}",
        flush=True,
    )


def _assert_jaeger_if_configured(
    *,
    required_services: tuple[str, ...],
    required_spans: tuple[str, ...] = (),
    operation: str | None = None,
) -> None:
    jaeger = os.environ.get("JAEGER_QUERY_URL", "").rstrip("/")
    if not jaeger:
        return
    from jaeger_trace import assert_trace_spans

    trace = assert_trace_spans(
        jaeger,
        required_services=required_services,
        required_spans=required_spans,
        operation=operation,
    )
    print(json.dumps(trace, indent=2), flush=True)


def _get(url: str, api_key: str) -> tuple[int, object]:
    request = urllib.request.Request(
        url, headers={"X-API-Key": api_key, "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}
    except urllib.error.URLError as exc:
        print(f"waiting for {url}: {exc.reason}", file=sys.stderr)
        return 0, {}


if __name__ == "__main__":
    main()
