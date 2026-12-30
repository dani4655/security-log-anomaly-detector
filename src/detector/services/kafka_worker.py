"""Apply one Kafka record: map, dedupe, ingest, or dead-letter.

Offset commits stay with the caller. This module retries a transient database
error with exponential backoff and does not commit anything on that path.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from sqlalchemy.exc import DBAPIError, IntegrityError, InterfaceError, OperationalError
from sqlalchemy.orm import Session

from detector.db import session_scope
from detector.models import ProcessedEvent
from detector.schemas import EventCreate
from detector.services.gate_events import ERROR_REASON_HEADER, MappingError, parse_gate_event
from detector.services.ingest import IngestError, store_and_score
from detector.services.kafka_metrics import bump
from detector.tracing import consume_span

logger = logging.getLogger(__name__)


class TransientDatabaseError(Exception):
    """The database write should be tried again. The offset stays uncommitted."""


class TransientBrokerError(Exception):
    """A produce or commit call to the broker should be tried again."""


@dataclass(frozen=True)
class ConsumedRecord:
    value: bytes
    headers: tuple[tuple[str, bytes | None], ...] = ()
    key: bytes | None = None
    topic: str = "site.gate-events"
    partition: int = 0
    offset: int = 0


PublishDlq = Callable[[ConsumedRecord, str], Awaitable[None]]
Commit = Callable[[], Awaitable[None]]
Sleep = Callable[[float], Awaitable[None]]
Apply = Callable[[str, EventCreate, int | None], str]
NoteDlq = Callable[[int | None], None]


def is_transient_db_error(exc: BaseException) -> bool:
    if isinstance(exc, TransientDatabaseError):
        return True
    if isinstance(exc, (OperationalError, InterfaceError, TimeoutError, ConnectionError)):
        return True
    return isinstance(exc, DBAPIError) and bool(getattr(exc, "connection_invalidated", False))


def apply_gate_event(event_id: str, event: EventCreate, lag: int | None) -> str:
    """Ingest one mapped event. Returns `ingested` or `deduped`."""

    try:
        with session_scope() as session:
            return ingest_gate_message(session, event_id, event, lag)
    except IngestError:
        raise
    except Exception as exc:
        if is_transient_db_error(exc):
            raise TransientDatabaseError(str(exc)) from exc
        raise


def record_dlq(lag: int | None) -> None:
    try:
        with session_scope() as session:
            bump(session, dlq=1, lag=lag)
    except Exception as exc:
        if is_transient_db_error(exc):
            raise TransientDatabaseError(str(exc)) from exc
        raise


def record_lag(lag: int | None) -> None:
    if lag is None:
        return
    try:
        with session_scope() as session:
            bump(session, lag=lag)
    except Exception:
        logger.warning("could not store consumer lag", exc_info=True)


def dlq_headers(record: ConsumedRecord, reason: str) -> list[tuple[str, bytes]]:
    """Original headers plus `error-reason`. The payload itself is unchanged."""

    headers = [(key, value) for key, value in record.headers if value is not None]
    headers.append((ERROR_REASON_HEADER, reason.encode("utf-8")))
    return headers


def ingest_gate_message(
    session: Session, event_id: str, event: EventCreate, lag: int | None
) -> str:
    """Claim `event_id` and ingest in the caller's transaction.

    The claim is flushed, not committed. A later failure rolls the claim back
    with the swipe, so a dead-lettered id can be published again. A unique
    violation means another transaction already stored this id.
    """

    if session.get(ProcessedEvent, event_id) is not None:
        bump(session, deduped=1, lag=lag)
        return "deduped"
    session.add(ProcessedEvent(event_id=event_id))
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        bump(session, deduped=1, lag=lag)
        return "deduped"
    store_and_score(session, [event], source="kafka")
    bump(session, consumed=1, lag=lag)
    return "ingested"


def ingest_error_reason(exc: IngestError) -> str:
    if not exc.errors:
        return _one_line(exc.message)
    detail = str(exc.errors[0].get("message", ""))
    if detail:
        return _one_line(f"{exc.message}: {detail}")
    return _one_line(exc.message)


async def process_and_commit(
    record: ConsumedRecord,
    *,
    publish_dlq: PublishDlq,
    commit: Commit,
    sleep: Sleep = asyncio.sleep,
    apply: Apply | None = None,
    note_dlq: NoteDlq | None = None,
    lag: int | None = None,
    retry_min: float = 0.5,
    retry_max: float = 30.0,
) -> str:
    """Handle one record, then commit its offset. Transient failures retry first."""

    disposition = await handle_record(
        record,
        publish_dlq=publish_dlq,
        sleep=sleep,
        apply=apply,
        note_dlq=note_dlq,
        lag=lag,
        retry_min=retry_min,
        retry_max=retry_max,
    )
    await _commit_when_ready(commit, sleep, retry_min, retry_max)
    return disposition


async def handle_record(
    record: ConsumedRecord,
    *,
    publish_dlq: PublishDlq,
    sleep: Sleep = asyncio.sleep,
    apply: Apply | None = None,
    note_dlq: NoteDlq | None = None,
    lag: int | None = None,
    retry_min: float = 0.5,
    retry_max: float = 30.0,
) -> str:
    apply_fn = apply or apply_gate_event
    note_fn = note_dlq or record_dlq
    with consume_span(record.headers) as span:
        span.set_attribute("messaging.system", "kafka")
        span.set_attribute("messaging.destination.name", record.topic)
        try:
            event_id, event = parse_gate_event(record.value, record.headers)
        except MappingError as exc:
            await _deliver_dlq(
                record,
                exc.reason,
                publish_dlq=publish_dlq,
                note_dlq=note_fn,
                sleep=sleep,
                lag=lag,
                retry_min=retry_min,
                retry_max=retry_max,
            )
            return "dlq"

        delay = retry_min
        while True:
            try:
                disposition = await asyncio.to_thread(apply_fn, event_id, event, lag)
            except IngestError as exc:
                await _deliver_dlq(
                    record,
                    ingest_error_reason(exc),
                    publish_dlq=publish_dlq,
                    note_dlq=note_fn,
                    sleep=sleep,
                    lag=lag,
                    retry_min=retry_min,
                    retry_max=retry_max,
                )
                return "dlq"
            except TransientDatabaseError:
                logger.warning("transient database error; retrying in %.1fs", delay)
                await sleep(delay)
                delay = min(delay * 2, retry_max)
                continue
            if disposition not in {"ingested", "deduped"}:
                raise RuntimeError(f"unexpected disposition {disposition}")
            span.set_attribute("detector.disposition", disposition)
            return disposition


async def _deliver_dlq(
    record: ConsumedRecord,
    reason: str,
    *,
    publish_dlq: PublishDlq,
    note_dlq: NoteDlq,
    sleep: Sleep,
    lag: int | None,
    retry_min: float,
    retry_max: float,
) -> None:
    delay = retry_min
    while True:
        try:
            await publish_dlq(record, reason)
            await asyncio.to_thread(note_dlq, lag)
            return
        except (TransientDatabaseError, TransientBrokerError):
            logger.warning("transient failure while writing the DLQ; retrying in %.1fs", delay)
            await sleep(delay)
            delay = min(delay * 2, retry_max)


async def _commit_when_ready(
    commit: Commit, sleep: Sleep, retry_min: float, retry_max: float
) -> None:
    delay = retry_min
    while True:
        try:
            await commit()
            return
        except TransientBrokerError:
            logger.warning("transient failure while committing offsets; retrying in %.1fs", delay)
            await sleep(delay)
            delay = min(delay * 2, retry_max)


def _one_line(text: str) -> str:
    compact = " ".join(text.split())
    return compact[:500]
