"""Runtime settings.

Environment variables override the defaults. The demo API key is a local
placeholder, not a credential for any real system.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://detector:detector@localhost:5432/detector"
    api_key: str = "demo-api-key"
    seed_on_startup: bool = False
    model_path: str = "var/isolation_forest.joblib"
    log_level: str = "INFO"
    synthetic_seed: int = 42
    min_train_events: int = 80
    # Off by default so the API, the tests, and the demo compose start with no broker.
    kafka_enabled: bool = False
    kafka_bootstrap_servers: str = "localhost:9092"
    kafka_group_id: str = "security-log-anomaly-detector"
    kafka_client_id: str = "detector-consumer"
    kafka_topic: str = "site.gate-events"
    kafka_dlq_topic: str = "site.gate-events.dlq"
    kafka_retry_min_seconds: float = 0.5
    kafka_retry_max_seconds: float = 30.0


@lru_cache
def get_settings() -> Settings:
    return Settings()
