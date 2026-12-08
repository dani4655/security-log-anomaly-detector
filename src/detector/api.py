"""HTTP routes."""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from detector.auth import require_api_key
from detector.config import get_settings
from detector.db import get_session, session_scope
from detector.models import Alert, Event
from detector.schemas import (
    AlertPage,
    AlertRead,
    AlertUpdate,
    BadgeProfile,
    EventBatch,
    EventCreate,
    HealthResponse,
    IngestResponse,
    MetricsResponse,
)
from detector.services.ingest import IngestError, catalog_errors, insert_events, parse_csv
from detector.services.metrics import evaluate
from detector.services.model import fit_bundle, model_path, save_bundle
from detector.services.pipeline import events_frame, sync_alerts
from detector.services.profiles import build_profile
from detector.site import SITE_TIMEZONE, as_utc

MAX_CSV_BYTES = 5_000_000

public_router = APIRouter()
private_router = APIRouter(dependencies=[Depends(require_api_key)])


@public_router.get("/health", response_model=HealthResponse, tags=["health"])
def health() -> HealthResponse | JSONResponse:
    """Liveness probe. Does not require an API key."""

    database = "ok"
    try:
        with session_scope() as session:
            session.execute(text("SELECT 1"))
    except Exception:
        database = "error"
    body = HealthResponse(
        status="ok" if database == "ok" else "degraded",
        database=database,
        model_loaded=model_path().exists(),
    )
    if database != "ok":
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=body.model_dump()
        )
    return body


@private_router.post(
    "/events",
    response_model=IngestResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["events"],
)
async def create_events(
    request: Request, session: Session = Depends(get_session)
) -> IngestResponse:
    """Ingest one badge event, a JSON array of events, or `{"events": [...]}`."""

    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Request body must be JSON") from exc
    try:
        events = coerce_events(payload)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc
    except IngestError as exc:
        raise _ingest_http(exc) from exc
    return _store_events(session, events, source="api")


@private_router.post(
    "/events/upload",
    response_model=IngestResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["events"],
)
async def upload_events(
    file: UploadFile = File(description="CSV with the badge-event columns."),
    session: Session = Depends(get_session),
) -> IngestResponse:
    """Ingest a CSV export. Optional columns: planted_anomaly, anomaly_type."""

    raw = await file.read()
    if len(raw) > MAX_CSV_BYTES:
        raise HTTPException(status_code=413, detail="CSV exceeds 5 MB")
    try:
        events = parse_csv(raw)
    except IngestError as exc:
        raise _ingest_http(exc) from exc
    return _store_events(session, events, source="csv")


@private_router.get("/alerts", response_model=AlertPage, tags=["alerts"])
def list_alerts(
    session: Session = Depends(get_session),
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    zone: str | None = None,
    on_date: date | None = Query(
        default=None, alias="date", description="Site-local calendar date."
    ),
    alert_status: str | None = Query(
        default=None, alias="status", pattern="^(open|acknowledged|false_positive)$"
    ),
    badge_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> AlertPage:
    """List alerts. Filter by severity, zone, site-local date, status, or badge."""

    filters = []
    if severity:
        filters.append(Alert.severity == severity)
    if zone:
        filters.append(Alert.zone == zone)
    if alert_status:
        filters.append(Alert.status == alert_status)
    if badge_id:
        filters.append(Alert.badge_id == badge_id)
    if on_date is not None:
        start = datetime.combine(on_date, time.min, tzinfo=SITE_TIMEZONE).astimezone(UTC)
        filters.append(Alert.occurred_at >= start)
        filters.append(Alert.occurred_at < start + timedelta(days=1))
    count_stmt = select(func.count()).select_from(Alert)
    list_stmt = select(Alert).order_by(Alert.occurred_at.desc(), Alert.id.desc())
    if filters:
        count_stmt = count_stmt.where(*filters)
        list_stmt = list_stmt.where(*filters)
    total = session.scalar(count_stmt) or 0
    rows = session.scalars(list_stmt.limit(limit).offset(offset)).all()
    return AlertPage(
        items=[_alert_read(row) for row in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@private_router.get("/alerts/{alert_id}", response_model=AlertRead, tags=["alerts"])
def get_alert(alert_id: int, session: Session = Depends(get_session)) -> AlertRead:
    """Return one alert, including score and reasons."""

    row = session.get(Alert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _alert_read(row)


@private_router.patch("/alerts/{alert_id}", response_model=AlertRead, tags=["alerts"])
def update_alert(
    alert_id: int, body: AlertUpdate, session: Session = Depends(get_session)
) -> AlertRead:
    """Acknowledge an alert, or mark it as a false positive with a note.

    A false-positive row is kept. Later detection runs will not reopen it.
    """

    row = session.get(Alert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if body.status is not None:
        row.status = body.status
    if body.note is not None:
        row.note = body.note.strip()
    row.updated_at = datetime.now(UTC)
    session.flush()
    return _alert_read(row)


@private_router.get("/badges/{badge_id}/profile", response_model=BadgeProfile, tags=["badges"])
def badge_profile(badge_id: str, session: Session = Depends(get_session)) -> BadgeProfile:
    """Summarize one badge: hours, zones, denial rate, and open alerts."""

    profile = build_profile(session, badge_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Badge not found")
    return BadgeProfile.model_validate(profile)


@private_router.post("/model/train", response_model=MetricsResponse, tags=["model"])
def train_model(session: Session = Depends(get_session)) -> MetricsResponse:
    """Fit IsolationForest on stored events, rescore alerts, and return metrics."""

    settings = get_settings()
    count = session.scalar(select(func.count()).select_from(Event)) or 0
    if count < settings.min_train_events:
        raise HTTPException(
            status_code=400,
            detail=f"Need at least {settings.min_train_events} events to train; found {count}.",
        )
    events = list(session.scalars(select(Event).order_by(Event.occurred_at, Event.id)))
    try:
        bundle = fit_bundle(events_frame(events))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    save_bundle(bundle)
    sync_alerts(session)
    metrics = evaluate(session)
    if metrics is None:
        raise HTTPException(status_code=500, detail="Model was saved but metrics could not be read")
    return MetricsResponse.model_validate(metrics)


@private_router.get("/model/metrics", response_model=MetricsResponse, tags=["model"])
def model_metrics(session: Session = Depends(get_session)) -> MetricsResponse:
    """Precision, recall, and F1 of current alerts against planted labels."""

    metrics = evaluate(session)
    if metrics is None:
        raise HTTPException(status_code=404, detail="No trained model. POST /model/train first.")
    return MetricsResponse.model_validate(metrics)


def coerce_events(payload: object) -> list[EventCreate]:
    if isinstance(payload, list):
        return [EventCreate.model_validate(item) for item in payload]
    if isinstance(payload, dict) and "events" in payload and "badge_id" not in payload:
        return EventBatch.model_validate(payload).events
    if isinstance(payload, dict):
        return [EventCreate.model_validate(payload)]
    raise IngestError(
        "JSON body must be an event, a list of events, or an object with an events array"
    )


def _store_events(session: Session, events: list[EventCreate], source: str) -> IngestResponse:
    if not events:
        raise HTTPException(status_code=400, detail="No events to store")
    errors = catalog_errors(events)
    if errors:
        raise HTTPException(
            status_code=422,
            detail={"message": "Events do not match the site catalog", "errors": errors[:20]},
        )
    rows = insert_events(session, events, source=source)
    created = sync_alerts(session)
    return IngestResponse(
        inserted=len(rows), event_ids=[row.id for row in rows], alerts_created=created
    )


def _alert_read(row: Alert) -> AlertRead:
    return AlertRead(
        id=row.id,
        badge_id=row.badge_id,
        zone=row.zone,
        door_id=row.door_id,
        zone_sensitivity=row.zone_sensitivity,
        severity=row.severity,  # type: ignore[arg-type]
        score=row.score,
        reasons=list(row.reasons or []),
        detectors=list(row.detectors or []),
        event_ids=[int(event_id) for event_id in (row.event_ids or [])],
        occurred_at=as_utc(row.occurred_at),
        status=row.status,  # type: ignore[arg-type]
        note=row.note,
        created_at=as_utc(row.created_at),
        updated_at=as_utc(row.updated_at),
    )


def _ingest_http(exc: IngestError) -> HTTPException:
    if exc.errors:
        return HTTPException(
            status_code=exc.status_code, detail={"message": exc.message, "errors": exc.errors[:20]}
        )
    return HTTPException(status_code=exc.status_code, detail=exc.message)
