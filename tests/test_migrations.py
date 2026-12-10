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
        "alembic_version",
    } <= names
    processed = inspect(create_engine(url)).get_pk_constraint("processed_events")
    assert processed["constrained_columns"] == ["event_id"]
    get_settings.cache_clear()
