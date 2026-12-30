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
    # demo and test may keep the placeholder JWT secret. Any other value refuses
    # to start until JWT_SECRET is set to a non-default string.
    app_env: str = "demo"
    jwt_secret: str = "demo-jwt-secret-not-for-production"
    jwt_issuer: str = "badge-log-anomaly-detector"
    jwt_audience: str = "badge-log-api"
    jwt_ttl_seconds: int = 900
    rate_limit_enabled: bool = True
    rate_limit_backend: str = "memory"
    rate_limit_window_seconds: float = 60.0
    rate_limit_principal_requests: int = 300
    rate_limit_ip_requests: int = 600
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
    # Off by default so the API process does not start a delivery loop.
    # `python -m detector.webhook_worker` is the separate process.
    webhook_worker_in_process: bool = False
    webhook_allow_local_urls: bool = False
    webhook_http_timeout_seconds: float = 5.0
    webhook_max_attempts: int = 5
    webhook_backoff_base_seconds: float = 2.0
    webhook_backoff_max_seconds: float = 300.0
    webhook_dispatch_batch_size: int = 20
    webhook_worker_poll_seconds: float = 2.0
    webhook_signature_max_age_seconds: int = 300
    webhook_sla_critical_minutes: int = 15
    webhook_sla_high_minutes: int = 60
    webhook_sla_medium_minutes: int = 0
    webhook_sla_low_minutes: int = 0
    # Default investigation provider is a local template. The OpenAI-compatible
    # client is used only when investigation_provider is "openai".
    investigation_provider: str = "template"
    investigation_openai_base_url: str = ""
    investigation_openai_api_key: str = ""
    investigation_openai_model: str = ""
    investigation_openai_timeout_seconds: float = 10.0
    # Empty keeps tracing off. Set this to the collector, for example
    # http://jaeger:4318, to export spans. Tests leave it empty.
    otel_exporter_otlp_endpoint: str = ""
    otel_service_name: str = "security-log-anomaly-detector"


@lru_cache
def get_settings() -> Settings:
    return Settings()
