"""Alembic upgrade creates the tables the application expects."""

import os

import pytest
from sqlalchemy import create_engine, inspect, text

from detector.config import get_settings

EXPECTED_TABLES = {
    "events",
    "alerts",
    "patrol_routes",
    "patrol_shifts",
    "processed_events",
    "kafka_consumer_metrics",
    "suppressions",
    "model_versions",
    "drift_checks",
    "webhook_targets",
    "webhook_deliveries",
    "alembic_version",
}


def _assert_head_schema(url: str) -> None:
    engine = create_engine(url)
    inspector = inspect(engine)
    names = set(inspector.get_table_names())
    assert names >= EXPECTED_TABLES
    processed = inspector.get_pk_constraint("processed_events")
    assert processed["constrained_columns"] == ["event_id"]
    alert_columns = {column["name"] for column in inspector.get_columns("alerts")}
    assert {"feedback_reason", "suppressed", "escalated_at"} <= alert_columns
    version_columns = {column["name"] for column in inspector.get_columns("model_versions")}
    assert {"window_start", "window_end", "parameters", "metrics", "excluded_event_count"} <= (
        version_columns
    )
    drift_columns = {column["name"] for column in inspector.get_columns("drift_checks")}
    assert {
        "feature",
        "psi",
        "status",
        "reference_samples",
        "recent_samples",
        "model_version_id",
        "checked_at",
    } <= drift_columns
    target_columns = {column["name"] for column in inspector.get_columns("webhook_targets")}
    assert {"name", "url", "secret", "min_severity", "tier", "enabled", "created_at"} <= (
        target_columns
    )
    delivery_columns = {column["name"] for column in inspector.get_columns("webhook_deliveries")}
    assert {
        "alert_id",
        "target_id",
        "event_type",
        "payload_json",
        "status",
        "attempts",
        "max_attempts",
        "next_attempt_at",
        "last_http_status",
        "last_error",
        "delivered_at",
        "traceparent",
        "tracestate",
    } <= delivery_columns
    unique = inspector.get_unique_constraints("webhook_deliveries")
    unique_cols = {tuple(item["column_names"]) for item in unique}
    assert ("alert_id", "target_id", "event_type") in unique_cols
    indexes = {item["name"] for item in inspector.get_indexes("webhook_deliveries")}
    assert "ix_webhook_deliveries_status_next_attempt_at" in indexes
    engine.dispose()


def test_alembic_upgrade_on_sqlite(tmp_path, monkeypatch):
    database = tmp_path / "migrated.db"
    url = "sqlite+pysqlite:///" + database.as_posix()
    monkeypatch.setenv("DATABASE_URL", url)
    get_settings.cache_clear()
    from alembic import command
    from alembic.config import Config

    command.upgrade(Config("alembic.ini"), "head")
    _assert_head_schema(url)
    get_settings.cache_clear()


def test_alembic_upgrade_and_downgrade_webhooks_on_sqlite(tmp_path, monkeypatch):
    database = tmp_path / "migrated-down.db"
    url = "sqlite+pysqlite:///" + database.as_posix()
    monkeypatch.setenv("DATABASE_URL", url)
    get_settings.cache_clear()
    from alembic import command
    from alembic.config import Config

    config = Config("alembic.ini")
    command.upgrade(config, "head")
    command.downgrade(config, "0005_drift_checks")
    inspector = inspect(create_engine(url))
    names = set(inspector.get_table_names())
    assert "webhook_targets" not in names
    assert "webhook_deliveries" not in names
    alert_columns = {column["name"] for column in inspector.get_columns("alerts")}
    assert "escalated_at" not in alert_columns
    command.upgrade(config, "head")
    _assert_head_schema(url)
    get_settings.cache_clear()


def _postgres_url() -> str | None:
    return os.environ.get("WEBHOOK_TEST_DATABASE_URL") or os.environ.get("TEST_DATABASE_URL")


@pytest.mark.skipif(_postgres_url() is None, reason="PostgreSQL URL is not configured")
def test_alembic_upgrade_and_downgrade_on_postgres(monkeypatch):
    url = _postgres_url()
    assert url is not None
    monkeypatch.setenv("DATABASE_URL", url)
    get_settings.cache_clear()
    from alembic import command
    from alembic.config import Config

    engine = create_engine(url)
    with engine.begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    engine.dispose()
    config = Config("alembic.ini")
    command.upgrade(config, "head")
    _assert_head_schema(url)
    command.downgrade(config, "0005_drift_checks")
    inspector = inspect(create_engine(url))
    names = set(inspector.get_table_names())
    assert "webhook_targets" not in names
    assert "webhook_deliveries" not in names
    command.upgrade(config, "head")
    _assert_head_schema(url)
    get_settings.cache_clear()
