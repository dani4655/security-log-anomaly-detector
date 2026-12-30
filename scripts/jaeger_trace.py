"""Query the local Jaeger API and require one trace to cover the named services."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

CHECK_IN_OPERATION = "http post /api/v1/gates/check-in"
REQUIRED_SPANS = (
    "http post /api/v1/gates/check-in",
    "kafka.consume",
    "model.score",
    "webhook.deliver",
)


def assert_trace_spans(
    jaeger: str,
    *,
    required_services: tuple[str, ...],
    required_spans: tuple[str, ...] = (),
    operation: str | None = None,
    timeout_seconds: float = 60,
) -> dict:
    deadline = time.monotonic() + timeout_seconds
    last_error = "no traces yet"
    while time.monotonic() < deadline:
        traces = _search(jaeger, operation=operation)
        for trace in traces:
            services = _services(trace)
            names = {name for group in _span_names(trace).values() for name in group}
            if required_services and not set(required_services) <= services:
                continue
            if required_spans and not set(required_spans) <= names:
                continue
            if not required_services and not services:
                continue
            return {
                "trace_id": trace.get("traceID"),
                "services": sorted(services),
                "spans": _span_names(trace),
            }
        last_error = f"looked at {len(traces)} traces"
        time.sleep(2)
    raise SystemExit(f"Jaeger did not show the expected trace ({last_error})")


def _search(jaeger: str, *, operation: str | None) -> list[dict]:
    found: list[dict] = []
    seen: set[str] = set()
    if operation:
        service = (
            "site-access-manager"
            if operation == CHECK_IN_OPERATION
            else "security-log-anomaly-detector-consumer"
        )
        queries = [(service, operation)]
    else:
        queries = [
            (service, None)
            for service in (
                "site-access-manager",
                "security-log-anomaly-detector-consumer",
                "security-log-anomaly-detector",
                "security-log-anomaly-detector-webhook",
            )
        ]
    for service, op in queries:
        params = {"service": service, "limit": 20, "lookback": "1h"}
        if op:
            params["operation"] = op
        query = urllib.parse.urlencode(params)
        payload = _get(f"{jaeger}/api/traces?{query}")
        for trace in payload.get("data") or []:
            trace_id = str(trace.get("traceID"))
            if trace_id in seen:
                continue
            seen.add(trace_id)
            found.append(trace)
    return found


def _services(trace: dict) -> set[str]:
    processes = trace.get("processes") or {}
    names = set()
    for process in processes.values():
        name = process.get("serviceName")
        if name:
            names.add(str(name))
    return names


def _span_names(trace: dict) -> dict[str, list[str]]:
    processes = trace.get("processes") or {}
    grouped: dict[str, set[str]] = {}
    for span in trace.get("spans") or []:
        process = processes.get(span.get("processID"), {})
        service = str(process.get("serviceName") or "unknown")
        grouped.setdefault(service, set()).add(str(span.get("operationName")))
    return {service: sorted(names) for service, names in grouped.items()}


def _get(url: str) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read().decode())
    except (urllib.error.URLError, json.JSONDecodeError):
        return {}
