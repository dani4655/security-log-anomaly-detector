"""HTTP routes."""

from __future__ import annotations

import logging
from datetime import UTC, date, datetime, time, timedelta

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from detector.auth import require_api_key
from detector.db import get_session, session_scope
from detector.investigation.schemas import InvestigationResponse
from detector.investigation.service import AlertNotFoundError, investigate_alert
from detector.models import Alert, ModelVersion, PatrolRoute, PatrolShift, Suppression
from detector.schemas import (
    AlertPage,
    AlertRead,
    AlertUpdate,
    BadgeProfile,
    DriftResponse,
    EventBatch,
    EventCreate,
    GuardPatrolSummary,
    HealthResponse,
    IngestResponse,
    MetricsResponse,
    ModelVersionRead,
    PatrolShiftDetail,
    PatrolShiftPage,
    PatrolShiftRead,
    PatrolShiftTrend,
    RouteCreate,
    RouteRead,
    RouteStop,
    SuppressionCreate,
    SuppressionRead,
    TimelineSwipe,
)
from detector.services.drift import compute_drift
from detector.services.feedback import apply_suppressions
from detector.services.ingest import IngestError, parse_csv, store_and_score
from detector.services.metrics import evaluate
from detector.services.model import model_path
from detector.services.patrol import shift_alerts, shift_timeline
from detector.services.profiles import build_profile
from detector.services.prometheus_metrics import (
    EXPOSITION_MEDIA_TYPE,
    refresh_runtime_gauges,
    render_metrics,
)
from detector.services.training import TrainingError, run_training
from detector.site import DOORS, SITE_TIMEZONE, as_utc

MAX_CSV_BYTES = 5_000_000

logger = logging.getLogger(__name__)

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


@public_router.get("/metrics", tags=["health"])
def prometheus_metrics() -> Response:
    """Prometheus text for this process. No API key.

    Request count and latency are in-process. Kafka totals, the active model
    id, and feature PSI are refreshed from the database when it is reachable.
    A database error still returns the in-process series. This is a local
    scrape target for the synthetic demo.
    """

    try:
        with session_scope() as session:
            refresh_runtime_gauges(session)
    except Exception:
        logger.exception("prometheus runtime gauge refresh failed")
    return Response(content=render_metrics(), media_type=EXPOSITION_MEDIA_TYPE)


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
    include_suppressed: bool = Query(
        default=False,
        description="When false, alerts flagged suppressed are left out of the page.",
    ),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> AlertPage:
    """List alerts. Filter by severity, zone, site-local date, status, or badge.

    Suppressed alerts stay in the database. They are omitted unless
    `include_suppressed` is true.
    """

    filters = []
    if not include_suppressed:
        filters.append(Alert.suppressed.is_(False))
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


@private_router.post(
    "/alerts/{alert_id}/investigation",
    response_model=InvestigationResponse,
    tags=["alerts"],
)
def investigate_alert_route(
    alert_id: int, session: Session = Depends(get_session)
) -> InvestigationResponse:
    """Return a cited investigation summary for one alert.

    The call is read-only: it does not change alert status, notes, or any
    other stored row. The default summarizer is a deterministic local template.
    """

    try:
        return investigate_alert(session, alert_id)
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Alert not found") from exc


@private_router.patch("/alerts/{alert_id}", response_model=AlertRead, tags=["alerts"])
def update_alert(
    alert_id: int, body: AlertUpdate, session: Session = Depends(get_session)
) -> AlertRead:
    """Acknowledge an alert, or mark it as a false positive with a note.

    A false-positive row is kept. Later detection runs will not reopen it.
    `feedback_reason` is `known_shift_pattern`, `maintenance`,
    `tailgating_drill`, or `other`. It is stored only on a false positive.
    The next `POST /model/train` excludes that alert's events from the fit.
    """

    row = session.get(Alert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if "feedback_reason" in body.model_fields_set:
        resulting = body.status if body.status is not None else row.status
        if resulting != "false_positive":
            raise HTTPException(
                status_code=422,
                detail="feedback_reason is only stored on a false positive",
            )
    if body.status is not None:
        row.status = body.status
        if body.status != "false_positive":
            row.feedback_reason = None
    if body.note is not None:
        row.note = body.note.strip()
    if "feedback_reason" in body.model_fields_set and row.status == "false_positive":
        row.feedback_reason = body.feedback_reason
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
    """Fit IsolationForest on the pre-holdout window, rescore, and return metrics.

    The last seven days of non-guard events are held out. Event ids on
    confirmed false positives are excluded from the fit, not down-weighted.
    A row is appended to `model_versions`.
    """

    try:
        metrics = run_training(session)
    except TrainingError as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc
    return MetricsResponse.model_validate(metrics)


@private_router.get("/model/metrics", response_model=MetricsResponse, tags=["model"])
def model_metrics(session: Session = Depends(get_session)) -> MetricsResponse:
    """Precision, recall, and F1 of current alerts against planted labels.

    The same payload includes Kafka consumer counters. Those counters stay at
    zero until `python -m detector.consumer` has handled a message. This route
    still returns 404 when no model has been trained.
    """

    metrics = evaluate(session)
    if metrics is None:
        raise HTTPException(status_code=404, detail="No trained model. POST /model/train first.")
    return MetricsResponse.model_validate(metrics)


@private_router.get("/model/drift", response_model=DriftResponse, tags=["model"])
def model_drift(session: Session = Depends(get_session)) -> DriftResponse:
    """PSI of recent swipes against the active model's training window.

    Status is ok below 0.1, warn from 0.1 up to 0.25, and drift at 0.25 or
    above. One `drift_checks` row is stored per feature. The route is 404
    when no model has been trained. Prometheus scrapes do not write those rows.
    """

    payload = compute_drift(session, persist=True)
    if payload is None:
        raise HTTPException(status_code=404, detail="No trained model. POST /model/train first.")
    return DriftResponse.model_validate(payload)


@private_router.get("/model/versions", response_model=list[ModelVersionRead], tags=["model"])
def model_versions(session: Session = Depends(get_session)) -> list[ModelVersionRead]:
    """Training history, newest first. Each row is one `POST /model/train`."""

    rows = session.scalars(select(ModelVersion).order_by(ModelVersion.id.desc())).all()
    return [_version_read(row) for row in rows]


@private_router.post(
    "/suppressions",
    response_model=SuppressionRead,
    status_code=status.HTTP_201_CREATED,
    tags=["suppressions"],
)
def create_suppression(
    body: SuppressionCreate, session: Session = Depends(get_session)
) -> SuppressionRead:
    """Flag matching alerts as suppressed. The alert rows are kept.

    Set exactly one of `badge_id`, `door_id`, or `zone`, plus the time window
    the rule covers and when the rule itself expires.
    """

    _check_suppression_scope(body)
    row = Suppression(
        badge_id=body.badge_id,
        door_id=body.door_id,
        zone=body.zone,
        starts_at=body.starts_at,
        ends_at=body.ends_at,
        expires_at=body.expires_at,
        created_by=body.created_by,
        note=body.note,
    )
    session.add(row)
    session.flush()
    apply_suppressions(session)
    return _suppression_read(row)


@private_router.get("/suppressions", response_model=list[SuppressionRead], tags=["suppressions"])
def list_suppressions(session: Session = Depends(get_session)) -> list[SuppressionRead]:
    """List suppression rules, newest first, including expired ones."""

    rows = session.scalars(select(Suppression).order_by(Suppression.id.desc())).all()
    return [_suppression_read(row) for row in rows]


@private_router.delete(
    "/suppressions/{suppression_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["suppressions"],
)
def delete_suppression(suppression_id: int, session: Session = Depends(get_session)) -> None:
    """Delete one suppression rule and clear flags that no remaining rule covers."""

    row = session.get(Suppression, suppression_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Suppression not found")
    session.delete(row)
    session.flush()
    apply_suppressions(session)


@private_router.get("/patrols/routes", response_model=list[RouteRead], tags=["patrols"])
def list_routes(session: Session = Depends(get_session)) -> list[RouteRead]:
    """List patrol routes. A route is an ordered set of readers and an interval."""

    rows = session.scalars(select(PatrolRoute).order_by(PatrolRoute.name, PatrolRoute.id)).all()
    return [_route_read(row) for row in rows]


@private_router.post(
    "/patrols/routes",
    response_model=RouteRead,
    status_code=status.HTTP_201_CREATED,
    tags=["patrols"],
)
def create_route(body: RouteCreate, session: Session = Depends(get_session)) -> RouteRead:
    """Define a patrol route. Shifts that use it are scored on the next analysis."""

    unknown = [door_id for door_id in body.door_ids if door_id not in DOORS]
    if unknown:
        known = ", ".join(sorted(DOORS))
        raise HTTPException(
            status_code=422,
            detail=f"Unknown door_id {unknown[0]}. Known doors: {known}",
        )
    taken = session.scalar(select(PatrolRoute.id).where(PatrolRoute.name == body.name))
    if taken is not None:
        raise HTTPException(status_code=409, detail="A route with that name already exists")
    row = PatrolRoute(
        name=body.name,
        expected_interval_minutes=body.expected_interval_minutes,
        door_ids=list(body.door_ids),
    )
    session.add(row)
    session.flush()
    return _route_read(row)


@private_router.get("/patrols/shifts", response_model=PatrolShiftPage, tags=["patrols"])
def list_shifts(
    session: Session = Depends(get_session),
    guard: str | None = Query(default=None, description="Guard badge id."),
    on_date: date | None = Query(
        default=None, alias="date", description="Site-local date the shift starts."
    ),
    min_score: float | None = Query(default=None, ge=0, le=100),
    max_score: float | None = Query(default=None, ge=0, le=100),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> PatrolShiftPage:
    """List scored shifts. Filter by guard, start date, and patrol score."""

    if min_score is not None and max_score is not None and min_score > max_score:
        raise HTTPException(status_code=422, detail="min_score cannot be greater than max_score")
    filters = []
    if guard:
        filters.append(PatrolShift.badge_id == guard)
    if on_date is not None:
        start = datetime.combine(on_date, time.min, tzinfo=SITE_TIMEZONE).astimezone(UTC)
        filters.append(PatrolShift.starts_at >= start)
        filters.append(PatrolShift.starts_at < start + timedelta(days=1))
    if min_score is not None:
        filters.append(PatrolShift.score >= min_score)
    if max_score is not None:
        filters.append(PatrolShift.score <= max_score)
    count_stmt = select(func.count()).select_from(PatrolShift)
    list_stmt = (
        select(PatrolShift, PatrolRoute)
        .join(PatrolRoute, PatrolShift.route_id == PatrolRoute.id)
        .order_by(PatrolShift.starts_at.desc(), PatrolShift.id.desc())
    )
    if filters:
        count_stmt = count_stmt.where(*filters)
        list_stmt = list_stmt.where(*filters)
    total = session.scalar(count_stmt) or 0
    rows = session.execute(list_stmt.limit(limit).offset(offset)).all()
    return PatrolShiftPage(
        items=[_shift_read(shift, route) for shift, route in rows],
        total=int(total),
        limit=limit,
        offset=offset,
    )


@private_router.get(
    "/patrols/shifts/{shift_id}", response_model=PatrolShiftDetail, tags=["patrols"]
)
def get_shift(shift_id: int, session: Session = Depends(get_session)) -> PatrolShiftDetail:
    """One shift: metrics, plain-language findings, swipe timeline, and patrol alerts."""

    shift = session.get(PatrolShift, shift_id)
    if shift is None:
        raise HTTPException(status_code=404, detail="Shift not found")
    route = session.get(PatrolRoute, shift.route_id)
    if route is None:
        raise HTTPException(status_code=404, detail="Route not found")
    base = _shift_read(shift, route)
    timeline = [
        TimelineSwipe(
            event_id=item["event_id"],
            occurred_at=as_utc(item["occurred_at"]),
            door_id=item["door_id"],
            zone=item["zone"],
            zone_sensitivity=item["zone_sensitivity"],
            result=item["result"],
            on_route=item["on_route"],
        )
        for item in shift_timeline(session, shift, route)
    ]
    return PatrolShiftDetail(
        **base.model_dump(),
        findings=list(shift.findings or []),
        timeline=timeline,
        alerts=[_alert_read(row) for row in shift_alerts(session, shift.id)],
    )


@private_router.get(
    "/patrols/guards/{badge_id}/summary",
    response_model=GuardPatrolSummary,
    tags=["patrols"],
)
def guard_summary(badge_id: str, session: Session = Depends(get_session)) -> GuardPatrolSummary:
    """Scores for one guard, oldest shift first, so a trend is visible."""

    shifts = list(
        session.scalars(
            select(PatrolShift)
            .where(PatrolShift.badge_id == badge_id)
            .order_by(PatrolShift.starts_at, PatrolShift.id)
        )
    )
    if not shifts:
        raise HTTPException(status_code=404, detail="No patrol shifts for this badge")
    scores = [shift.score for shift in shifts if shift.score is not None]
    if not scores:
        raise HTTPException(status_code=404, detail="Shifts exist but have not been scored")
    return GuardPatrolSummary(
        badge_id=badge_id,
        shift_count=len(shifts),
        average_score=round(sum(scores) / len(scores), 1),
        lowest_score=min(scores),
        highest_score=max(scores),
        shifts=[
            PatrolShiftTrend(
                id=shift.id,
                starts_at=as_utc(shift.starts_at),
                ends_at=as_utc(shift.ends_at),
                score=shift.score,
                coverage_pct=shift.coverage_pct,
            )
            for shift in shifts
        ],
    )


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
    try:
        return store_and_score(session, events, source=source)
    except IngestError as exc:
        raise _ingest_http(exc) from exc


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
        feedback_reason=row.feedback_reason,  # type: ignore[arg-type]
        suppressed=bool(row.suppressed),
        escalated_at=None if row.escalated_at is None else as_utc(row.escalated_at),
        created_at=as_utc(row.created_at),
        updated_at=as_utc(row.updated_at),
    )


def _suppression_read(row: Suppression) -> SuppressionRead:
    return SuppressionRead(
        id=row.id,
        badge_id=row.badge_id,
        door_id=row.door_id,
        zone=row.zone,
        starts_at=as_utc(row.starts_at),
        ends_at=as_utc(row.ends_at),
        expires_at=as_utc(row.expires_at),
        created_by=row.created_by,
        note=row.note,
        active=as_utc(row.expires_at) > datetime.now(UTC),
        created_at=as_utc(row.created_at),
    )


def _version_read(row: ModelVersion) -> ModelVersionRead:
    return ModelVersionRead(
        id=row.id,
        trained_at=as_utc(row.trained_at),
        window_start=as_utc(row.window_start),
        window_end=as_utc(row.window_end),
        holdout_start=as_utc(row.holdout_start),
        holdout_end=as_utc(row.holdout_end),
        parameters=dict(row.parameters or {}),
        metrics=dict(row.metrics or {}),
        training_events=row.training_events,
        excluded_event_count=row.excluded_event_count,
        created_at=as_utc(row.created_at),
    )


def _check_suppression_scope(body: SuppressionCreate) -> None:
    if body.door_id is not None and body.door_id not in DOORS:
        known = ", ".join(sorted(DOORS))
        raise HTTPException(
            status_code=422,
            detail=f"Unknown door_id {body.door_id}. Known doors: {known}",
        )
    if body.zone is not None:
        known_zones = sorted({door.zone for door in DOORS.values()})
        if body.zone not in known_zones:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown zone {body.zone}. Known zones: {', '.join(known_zones)}",
            )


def _route_read(row: PatrolRoute) -> RouteRead:
    stops = []
    for door_id in row.door_ids:
        door = DOORS.get(door_id)
        if door is None:
            continue
        stops.append(
            RouteStop(door_id=door.door_id, zone=door.zone, zone_sensitivity=door.zone_sensitivity)  # type: ignore[arg-type]
        )
    return RouteRead(
        id=row.id,
        name=row.name,
        expected_interval_minutes=row.expected_interval_minutes,
        door_ids=list(row.door_ids),
        stops=stops,
        created_at=as_utc(row.created_at),
    )


def _shift_read(shift: PatrolShift, route: PatrolRoute) -> PatrolShiftRead:
    return PatrolShiftRead(
        id=shift.id,
        badge_id=shift.badge_id,
        route_id=shift.route_id,
        route_name=route.name,
        starts_at=as_utc(shift.starts_at),
        ends_at=as_utc(shift.ends_at),
        coverage_pct=shift.coverage_pct,
        completed_rounds=shift.completed_rounds,
        expected_rounds=shift.expected_rounds,
        max_gap_minutes=shift.max_gap_minutes,
        average_round_minutes=shift.average_round_minutes,
        route_order_adherence=shift.route_order_adherence,
        sensitive_zone_coverage_pct=shift.sensitive_zone_coverage_pct,
        score=shift.score,
        finding_count=len(shift.findings or []),
    )


def _ingest_http(exc: IngestError) -> HTTPException:
    if exc.errors:
        return HTTPException(
            status_code=exc.status_code, detail={"message": exc.message, "errors": exc.errors[:20]}
        )
    return HTTPException(status_code=exc.status_code, detail=exc.message)
