"""Validate and store badge events from JSON or CSV."""

from __future__ import annotations

import io
import math
from typing import Any

import pandas as pd
from pydantic import ValidationError
from sqlalchemy.orm import Session

from detector.models import Event
from detector.schemas import EventCreate, IngestResponse
from detector.services.patrol import sync_patrols
from detector.services.pipeline import sync_alerts
from detector.services.prom import EVENTS_INGESTED
from detector.site import DOORS, as_utc, get_door

REQUIRED_COLUMNS = (
    "badge_id",
    "person_type",
    "door_id",
    "zone",
    "zone_sensitivity",
    "occurred_at",
    "result",
)
MAX_ROWS = 20_000


class IngestError(Exception):
    def __init__(
        self, message: str, status_code: int = 400, errors: list[dict] | None = None
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.errors = errors or []


def ensure_catalog(event: EventCreate) -> None:
    door = get_door(event.door_id)
    if door is None:
        known = ", ".join(sorted(DOORS))
        raise ValueError(f"Unknown door_id '{event.door_id}'. Known doors: {known}")
    if event.zone != door.zone or event.zone_sensitivity != door.zone_sensitivity:
        raise ValueError(
            f"Door {event.door_id} is {door.zone} ({door.zone_sensitivity}), "
            f"not {event.zone} ({event.zone_sensitivity})."
        )


def catalog_errors(events: list[EventCreate]) -> list[dict]:
    errors: list[dict] = []
    for index, event in enumerate(events):
        try:
            ensure_catalog(event)
        except ValueError as exc:
            errors.append({"index": index, "message": str(exc)})
    return errors


def store_and_score(session: Session, events: list[EventCreate], source: str) -> IngestResponse:
    """Validate against the door catalog, store the swipes, and rescore alerts.

    `POST /events` and the Kafka consumer both call this. The caller owns the
    transaction. An empty list is the HTTP layer's concern and is not accepted
    here.
    """

    errors = catalog_errors(events)
    if errors:
        raise IngestError(
            "Events do not match the site catalog",
            status_code=422,
            errors=errors,
        )
    rows = insert_events(session, events, source=source)
    created = sync_alerts(session)
    created += sync_patrols(session)
    return IngestResponse(
        inserted=len(rows),
        event_ids=[row.id for row in rows],
        alerts_created=created,
    )


def insert_events(session: Session, events: list[EventCreate], source: str) -> list[Event]:
    rows = [
        Event(
            badge_id=event.badge_id,
            person_type=event.person_type,
            door_id=event.door_id,
            zone=event.zone,
            zone_sensitivity=event.zone_sensitivity,
            occurred_at=event.occurred_at,
            result=event.result,
            planted_anomaly=event.planted_anomaly,
            anomaly_type=event.anomaly_type,
            source=source,
        )
        for event in events
    ]
    session.add_all(rows)
    session.flush()
    if rows:
        EVENTS_INGESTED.labels(source=source).inc(len(rows))
    return rows


def insert_frame(session: Session, frame: pd.DataFrame, source: str) -> int:
    payloads: list[EventCreate] = []
    occurred = pd.to_datetime(frame["occurred_at"], utc=True)
    for offset, record in enumerate(frame.to_dict(orient="records")):
        payloads.append(_frame_row(record, occurred.iloc[offset]))
    errors = catalog_errors(payloads)
    if errors:
        raise IngestError("Seed rows do not match the door catalog", errors=errors)
    insert_events(session, payloads, source)
    return len(payloads)


def parse_csv(raw: bytes) -> list[EventCreate]:
    if not raw.strip():
        raise IngestError("CSV is empty")
    try:
        frame = pd.read_csv(io.BytesIO(raw))
    except Exception as exc:
        raise IngestError(f"Could not parse CSV: {exc}") from exc
    frame.columns = [str(column).strip() for column in frame.columns]
    missing = [column for column in REQUIRED_COLUMNS if column not in frame.columns]
    if missing:
        raise IngestError("CSV is missing columns: " + ", ".join(missing))
    if frame.empty:
        raise IngestError("CSV has no data rows")
    if len(frame) > MAX_ROWS:
        raise IngestError(f"CSV exceeds {MAX_ROWS} rows")
    try:
        occurred = pd.to_datetime(frame["occurred_at"], utc=True, format="mixed")
    except Exception as exc:
        raise IngestError(f"Could not parse occurred_at: {exc}") from exc
    if occurred.isna().any():
        raise IngestError("occurred_at has empty values")

    payloads: list[EventCreate] = []
    errors: list[dict] = []
    for offset, record in enumerate(frame.to_dict(orient="records")):
        try:
            payloads.append(_frame_row(record, occurred.iloc[offset]))
        except (ValidationError, ValueError) as exc:
            errors.append({"row": offset + 2, "message": _short_error(exc)})
    if errors:
        raise IngestError("CSV has invalid rows", errors=errors)
    return payloads


def _frame_row(record: dict[str, Any], occurred: pd.Timestamp) -> EventCreate:
    moment = occurred.to_pydatetime()
    return EventCreate.model_validate(
        {
            "badge_id": _text(record.get("badge_id")),
            "person_type": _text(record.get("person_type")),
            "door_id": _text(record.get("door_id")),
            "zone": _text(record.get("zone")),
            "zone_sensitivity": _text(record.get("zone_sensitivity")),
            "occurred_at": as_utc(moment),
            "result": _text(record.get("result")),
            "planted_anomaly": _parse_bool(record.get("planted_anomaly", False)),
            "anomaly_type": _optional_text(record.get("anomaly_type")),
        }
    )


def _text(value: Any) -> str:
    if value is None or _is_nan(value):
        raise ValueError("Missing required value")
    return str(value).strip()


def _optional_text(value: Any) -> str | None:
    if value is None or _is_nan(value):
        return None
    text = str(value).strip()
    if text == "" or text.lower() in {"nan", "none"}:
        return None
    return text


def _parse_bool(value: Any) -> bool:
    if value is None or _is_nan(value):
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(int(value))
    text = str(value).strip().lower()
    if text in {"", "nan", "none"}:
        return False
    if text in {"1", "true", "t", "yes", "y"}:
        return True
    if text in {"0", "false", "f", "no", "n"}:
        return False
    raise ValueError(f"Invalid boolean value {value!r}")


def _is_nan(value: Any) -> bool:
    return isinstance(value, float) and math.isnan(value)


def _short_error(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        parts = []
        for error in exc.errors():
            loc = ".".join(str(item) for item in error.get("loc", []))
            parts.append(f"{loc}: {error.get('msg')}" if loc else str(error.get("msg")))
        return "; ".join(parts)
    return str(exc)
