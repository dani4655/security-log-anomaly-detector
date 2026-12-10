"""Consumer counters stored beside the events they describe.

The consumer process writes the row. The API process reads it on
`GET /model/metrics`, so the counters survive the process boundary.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from detector.models import KafkaConsumerMetric


def kafka_snapshot(session: Session) -> dict[str, int | None]:
    row = session.get(KafkaConsumerMetric, 1)
    if row is None:
        return {
            "kafka_consumed": 0,
            "kafka_deduped": 0,
            "kafka_dlq": 0,
            "kafka_consumer_lag": None,
        }
    return {
        "kafka_consumed": row.consumed,
        "kafka_deduped": row.deduped,
        "kafka_dlq": row.dlq,
        "kafka_consumer_lag": row.lag,
    }


def bump(
    session: Session,
    *,
    consumed: int = 0,
    deduped: int = 0,
    dlq: int = 0,
    lag: int | None = None,
) -> None:
    row = _row(session)
    row.consumed += consumed
    row.deduped += deduped
    row.dlq += dlq
    if lag is not None:
        row.lag = lag
    row.updated_at = datetime.now(UTC)


def _row(session: Session) -> KafkaConsumerMetric:
    existing = session.get(KafkaConsumerMetric, 1)
    if existing is not None:
        return existing
    row = KafkaConsumerMetric(
        id=1,
        consumed=0,
        deduped=0,
        dlq=0,
        lag=None,
        updated_at=datetime.now(UTC),
    )
    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
    except IntegrityError:
        session.expunge(row)
        raced = session.get(KafkaConsumerMetric, 1)
        if raced is None:
            raise
        return raced
    return row
