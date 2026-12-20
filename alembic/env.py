"""Alembic migration environment. The URL comes from application settings."""

from __future__ import annotations

import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from detector.config import get_settings
from detector.db import Base
from detector.models import (
    Alert,
    DriftCheck,
    Event,
    KafkaConsumerMetric,
    ModelVersion,
    PatrolRoute,
    PatrolShift,
    ProcessedEvent,
    Suppression,
    WebhookDelivery,
    WebhookTarget,
)

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata
assert Alert.__tablename__ == "alerts"
assert Event.__tablename__ == "events"
assert KafkaConsumerMetric.__tablename__ == "kafka_consumer_metrics"
assert ModelVersion.__tablename__ == "model_versions"
assert PatrolRoute.__tablename__ == "patrol_routes"
assert PatrolShift.__tablename__ == "patrol_shifts"
assert ProcessedEvent.__tablename__ == "processed_events"
assert Suppression.__tablename__ == "suppressions"
assert DriftCheck.__tablename__ == "drift_checks"
assert WebhookTarget.__tablename__ == "webhook_targets"
assert WebhookDelivery.__tablename__ == "webhook_deliveries"


def run_migrations_offline() -> None:
    context.configure(
        url=get_settings().database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    section = config.get_section(config.config_ini_section) or {}
    section["sqlalchemy.url"] = get_settings().database_url
    connectable = engine_from_config(section, prefix="sqlalchemy.", poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
