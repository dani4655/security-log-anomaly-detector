"""Map a site-access-manager gate event onto `EventCreate`.

The wire contract is schema version 1, documented in that service's
`docs/events.md` and encoded by `SiteEventPayload`. Topic names and the
`eventId` header match `EventTopics` and `EventHeaders`. Permit events are a
different topic and are not door reads.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable
from typing import Any

from pydantic import ValidationError

from detector.schemas import EventCreate
from detector.site import sam_reader

GATE_TOPIC = "site.gate-events"
DLQ_TOPIC = "site.gate-events.dlq"
EVENT_ID_HEADER = "eventId"
ERROR_REASON_HEADER = "error-reason"
SCHEMA_VERSION = 1

# 2026-01-21 02:14 America/Chicago. Critical, granted, and outside staffed hours,
# so the off-hours rule flags it without any other history. The reader and zone
# are the fictional campus catalog, which is what POST /events accepts.
DEMO_EVENT_ID = "b1d4e000-0000-4000-8000-000000000c01"
DEMO_BADGE_ID = "1042"
DEMO_OCCURRED_AT = "2026-01-21T08:14:00Z"

_REQUIRED = (
    "schemaVersion",
    "eventId",
    "eventType",
    "occurredAt",
    "siteZone",
    "readerId",
    "personRef",
    "result",
    "reason",
    "personType",
    "zoneSensitivity",
)
_GATE_RESULTS = {
    "gate.entry": "granted",
    "gate.exit": "granted",
    "gate.denied": "denied",
}
_PERMIT_TYPES = {
    "permit.requested",
    "permit.approved",
    "permit.rejected",
    "permit.revoked",
    "permit.expired",
}
_DOOR_ID_MAX = 32


class MappingError(Exception):
    """The record cannot be ingested. The caller sends it to the DLQ."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def after_hours_demo_payload() -> dict[str, Any]:
    """One contract-compliant gate entry the detector catalog can score."""

    return {
        "schemaVersion": SCHEMA_VERSION,
        "eventId": DEMO_EVENT_ID,
        "eventType": "gate.entry",
        "occurredAt": DEMO_OCCURRED_AT,
        "siteZone": "Isolation Suite",
        "readerId": "HC-C1",
        "personRef": DEMO_BADGE_ID,
        "result": "granted",
        "reason": None,
        "personType": "visitor",
        "zoneSensitivity": "critical",
    }


def parse_gate_event(
    raw: bytes, headers: Iterable[tuple[str, bytes | None]]
) -> tuple[str, EventCreate]:
    """Return `(event_id, EventCreate)` or raise `MappingError`."""

    body = _object(raw)
    _require_version(body)
    missing = [name for name in _REQUIRED if name not in body]
    if missing:
        raise MappingError("malformed message: missing " + ", ".join(missing))
    event_type = body["eventType"]
    if not isinstance(event_type, str):
        raise MappingError("malformed message: eventType must be a string")
    if event_type in _PERMIT_TYPES:
        raise MappingError("permit events are not door reads")
    if event_type not in _GATE_RESULTS:
        raise MappingError(f"unsupported event type: {event_type}")
    expected = _GATE_RESULTS[event_type]
    if body["result"] != expected:
        raise MappingError("malformed message: result does not match eventType")
    event_id = _event_id(body, headers)
    door_id, zone, sensitivity = _place(body)
    try:
        event = EventCreate.model_validate(
            {
                "badge_id": body["personRef"],
                "person_type": body["personType"],
                "door_id": door_id,
                "zone": zone,
                "zone_sensitivity": sensitivity,
                "occurred_at": body["occurredAt"],
                "result": expected,
                "planted_anomaly": False,
                "anomaly_type": body["reason"] if expected == "denied" else None,
            }
        )
    except ValidationError as exc:
        raise MappingError("malformed message: " + _validation_reason(exc)) from exc
    return event_id, event


def _object(raw: bytes) -> dict[str, Any]:
    if not raw:
        raise MappingError("malformed json")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MappingError("malformed json") from exc
    try:
        body = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MappingError("malformed json") from exc
    if not isinstance(body, dict):
        raise MappingError("malformed message: body must be a JSON object")
    return body


def _require_version(body: dict[str, Any]) -> None:
    if "schemaVersion" not in body:
        raise MappingError("malformed message: missing schemaVersion")
    version = body["schemaVersion"]
    if isinstance(version, bool) or not isinstance(version, (int, float)):
        raise MappingError(f"unknown schema version: {version!r}")
    if version != SCHEMA_VERSION:
        shown = int(version) if isinstance(version, float) and version.is_integer() else version
        raise MappingError(f"unknown schema version: {shown}")


def _event_id(body: dict[str, Any], headers: Iterable[tuple[str, bytes | None]]) -> str:
    header = _header(headers, EVENT_ID_HEADER)
    if header is not None:
        return _uuid(header, "eventId header")
    payload_id = body.get("eventId")
    if not isinstance(payload_id, str) or not payload_id.strip():
        raise MappingError("malformed message: eventId is required")
    return _uuid(payload_id.strip(), "eventId")


def _header(headers: Iterable[tuple[str, bytes | None]], name: str) -> str | None:
    for key, value in headers:
        if key != name or not value:
            continue
        try:
            text = value.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise MappingError("malformed message: eventId header is not utf-8") from exc
        if text:
            return text
    return None


def _uuid(value: str, label: str) -> str:
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise MappingError(f"malformed message: {label} must be a UUID") from exc
    return str(parsed)


def _place(body: dict[str, Any]) -> tuple[str, str, str]:
    """Return the catalog door, zone, and sensitivity for this gate read.

    A known SAM gate and zone code (demo seed and docs/events.md) becomes that
    pair's catalog door. The payload sensitivity has to match the seed. Any
    other reader is shortened to 32 characters and kept as a door id, which is
    how a Glassmere reader such as HC-C1 still ingests.
    """

    reader_id = _reader_id(body["readerId"])
    site_zone = body["siteZone"]
    sensitivity = body["zoneSensitivity"]
    if not isinstance(site_zone, str) or not isinstance(sensitivity, str):
        raise MappingError("malformed message: siteZone and zoneSensitivity must be strings")
    door = sam_reader(reader_id, site_zone.strip())
    if door is None:
        return reader_id, site_zone, sensitivity
    if sensitivity != door.zone_sensitivity:
        raise MappingError(
            f"zoneSensitivity {sensitivity} does not match {door.zone} ({door.zone_sensitivity})"
        )
    return door.door_id, door.zone, door.zone_sensitivity


def _reader_id(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MappingError("malformed message: readerId is required")
    shortened = value.strip()[:_DOOR_ID_MAX]
    if not shortened:
        raise MappingError("malformed message: readerId is required")
    return shortened


def _validation_reason(exc: ValidationError) -> str:
    parts: list[str] = []
    for error in exc.errors():
        loc = ".".join(str(item) for item in error.get("loc", ()))
        message = str(error.get("msg", "invalid"))
        parts.append(f"{loc}: {message}" if loc else message)
    return "; ".join(parts) or "invalid event"
