"""Alembic upgrade creates the tables the application expects."""

from sqlalchemy import create_engine, inspect

from detector.config import get_settings


def test_alembic_upgrade_on_sqlite(tmp_path, monkeypatch):
    database = tmp_path / "migrated.db"
    url = "sqlite+pysqlite:///" + database.as_posix()
    monkeypatch.setenv("DATABASE_URL", url)
    get_settings.cache_clear()
    from alembic import command
    from alembic.config import Config

    command.upgrade(Config("alembic.ini"), "head")
    names = set(inspect(create_engine(url)).get_table_names())
    assert {
        "events",
        "alerts",
        "patrol_routes",
        "patrol_shifts",
        "processed_events",
        "kafka_consumer_metrics",
        "suppressions",
        "model_versions",
        "drift_checks",
        "alembic_version",
    } <= names
    inspector = inspect(create_engine(url))
    processed = inspector.get_pk_constraint("processed_events")
    assert processed["constrained_columns"] == ["event_id"]
    alert_columns = {column["name"] for column in inspector.get_columns("alerts")}
    assert {"feedback_reason", "suppressed"} <= alert_columns
    version_columns = {column["name"] for column in inspector.get_columns("model_versions")}
    assert {"window_start", "window_end", "parameters", "metrics", "excluded_event_count"} <= (
        version_columns
    )
    drift_columns = {column["name"] for column in inspector.get_columns("drift_checks")}
    assert {
        "checked_at",
        "model_version_id",
        "feature",
        "psi",
        "status",
        "reference_samples",
        "recent_samples",
        "window_start",
        "window_end",
        "recent_start",
        "recent_end",
    } <= drift_columns
    get_settings.cache_clear()
