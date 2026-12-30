"""Kafka consumer for `site.gate-events`.

Run with `python -m detector.consumer`. `KAFKA_ENABLED` defaults to false, and
this process exits without connecting when the flag is off. Offsets are
committed only after the database write (or the dead-letter publish) succeeds.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer
from sqlalchemy import create_engine, text

from detector.config import get_settings
from detector.services.kafka_worker import (
    ConsumedRecord,
    TransientBrokerError,
    dlq_headers,
    process_and_commit,
    record_lag,
)
from detector.tracing import configure_tracing

logger = logging.getLogger(__name__)


def main() -> None:
    settings = get_settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    if not settings.kafka_enabled:
        logger.info("KAFKA_ENABLED is false. The consumer is not connecting to a broker.")
        return
    configure_tracing("security-log-anomaly-detector-consumer")
    wait_for_database()
    _migrate()
    asyncio.run(run_consumer())


async def run_consumer(*, stop_after: int | None = None, max_seconds: float | None = None) -> int:
    """Consume until stopped. Tests pass `stop_after` or `max_seconds`."""

    settings = get_settings()
    servers = [item.strip() for item in settings.kafka_bootstrap_servers.split(",") if item.strip()]
    consumer = AIOKafkaConsumer(
        settings.kafka_topic,
        bootstrap_servers=servers,
        group_id=settings.kafka_group_id,
        client_id=settings.kafka_client_id,
        enable_auto_commit=False,
        auto_offset_reset="earliest",
    )
    producer = AIOKafkaProducer(
        bootstrap_servers=servers,
        client_id=settings.kafka_client_id + "-dlq",
        acks="all",
    )
    handled = 0
    deadline = None if max_seconds is None else time.monotonic() + max_seconds

    async def publish_dlq(record: ConsumedRecord, reason: str) -> None:
        try:
            await producer.send_and_wait(
                settings.kafka_dlq_topic,
                value=record.value,
                key=record.key,
                headers=dlq_headers(record, reason),
            )
        except Exception as exc:
            raise TransientBrokerError(str(exc)) from exc

    async def commit() -> None:
        try:
            await consumer.commit()
        except Exception as exc:
            raise TransientBrokerError(str(exc)) from exc

    await _start_with_retry(consumer.start)
    await _start_with_retry(producer.start)
    logger.info(
        "consuming topic=%s group=%s dlq=%s",
        settings.kafka_topic,
        settings.kafka_group_id,
        settings.kafka_dlq_topic,
    )
    try:
        while stop_after is None or handled < stop_after:
            if deadline is not None and time.monotonic() >= deadline:
                break
            batches = await consumer.getmany(timeout_ms=1000, max_records=1)
            lag = await _partition_lag(consumer)
            if not batches:
                await asyncio.to_thread(record_lag, lag)
                continue
            for messages in batches.values():
                for message in messages:
                    record = ConsumedRecord(
                        value=message.value or b"",
                        headers=tuple(message.headers or ()),
                        key=message.key,
                        topic=message.topic,
                        partition=message.partition,
                        offset=message.offset,
                    )
                    disposition = await process_and_commit(
                        record,
                        publish_dlq=publish_dlq,
                        commit=commit,
                        lag=lag,
                        retry_min=settings.kafka_retry_min_seconds,
                        retry_max=settings.kafka_retry_max_seconds,
                    )
                    handled += 1
                    logger.info(
                        "handled topic=%s partition=%s offset=%s disposition=%s",
                        message.topic,
                        message.partition,
                        message.offset,
                        disposition,
                    )
                    if stop_after is not None and handled >= stop_after:
                        return handled
        return handled
    finally:
        await consumer.stop()
        await producer.stop()


async def _partition_lag(consumer: AIOKafkaConsumer) -> int | None:
    assignment = consumer.assignment()
    if not assignment:
        return None
    try:
        ends = await consumer.end_offsets(list(assignment))
    except Exception:
        logger.warning("could not read consumer end offsets", exc_info=True)
        return None
    total = 0
    for partition, end in ends.items():
        position = await consumer.position(partition)
        total += max(0, end - position)
    return total


async def _start_with_retry(start: Callable[[], Awaitable[None]]) -> None:
    delay = 1.0
    last: Exception | None = None
    for _ in range(30):
        try:
            await start()
            return
        except Exception as exc:
            last = exc
            logger.warning("broker not ready (%s); retrying in %.0fs", exc, delay)
            await asyncio.sleep(delay)
            delay = min(delay * 2, 10)
    raise SystemExit(f"broker not reachable: {last}")


def wait_for_database() -> None:
    settings = get_settings()
    engine = create_engine(settings.database_url, pool_pre_ping=True)
    last: Exception | None = None
    try:
        for attempt in range(30):
            try:
                with engine.connect() as connection:
                    connection.execute(text("SELECT 1"))
                logger.info("database is ready")
                return
            except Exception as exc:
                last = exc
                logger.info("database not ready (%s/30): %s", attempt + 1, exc)
                time.sleep(1)
    finally:
        engine.dispose()
    raise SystemExit(f"database not reachable: {last}")


def _migrate() -> None:
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    ini = Path("alembic.ini")
    if not ini.is_file():
        raise SystemExit("alembic.ini not found; run the consumer from the repository root")
    logger.info("running migrations")
    command.upgrade(Config(str(ini)), "head")


if __name__ == "__main__":
    main()
