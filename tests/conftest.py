"""API test client against a fresh SQLite file."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from detector.config import get_settings
from detector.db import Base, get_engine, reset_engine


@pytest.fixture
def client(tmp_path, monkeypatch) -> TestClient:
    database_path = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///" + database_path.as_posix())
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("SEED_ON_STARTUP", "false")
    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "model.joblib"))
    get_settings.cache_clear()
    reset_engine()
    from detector.main import create_app

    app = create_app()
    Base.metadata.create_all(bind=get_engine())
    with TestClient(app) as test_client:
        yield test_client
    reset_engine()
    get_settings.cache_clear()


@pytest.fixture
def auth_headers() -> dict[str, str]:
    return {"X-API-Key": "test-key"}
