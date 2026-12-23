from functools import lru_cache
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel"
    redis_url: str = "redis://localhost:6379/0"

    jwt_secret: str = "change-me-in-production-please-32b"  # noqa: S105 - dev default, refused in prod
    jwt_ttl_minutes: int = 60 * 8
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])

    rules_dir: Path = BASE_DIR / "rules"
    model_path: Path = BASE_DIR / "models" / "anomaly.joblib"

    # Ingestion limits: logs are hostile input, every request is bounded.
    max_batch_events: int = 1000
    max_line_bytes: int = 8192
    max_body_bytes: int = 2_000_000
    ingest_rate_per_minute: int = 600

    syslog_host: str = "0.0.0.0"  # noqa: S104 - container listens on all interfaces
    syslog_port: int = 5514

    stream_name: str = "sentinel:raw"
    stream_group: str = "detectors"
    stream_maxlen: int = 1_000_000
    # Addresses (or CIDRs, comma separated) allowed to set X-Forwarded-For: the dashboard's
    # nginx. Compose sets the Docker network range.
    forwarded_allow_ips: str = "127.0.0.1"
    login_max_failures: int = 5  # per account, then locked out for login_lockout_minutes
    login_lockout_minutes: int = 15
    dead_letter_stream: str = "sentinel:dlq"
    max_deliveries: int = 5  # a message that fails this often goes to the dead-letter stream
    alerts_channel: str = "sentinel:alerts"

    dedup_window_minutes: int = 30
    retention_days: int = 14
    anomaly_interval_seconds: int = 300

    webhook_urls: list[str] = Field(default_factory=list)
    # Base URL of the dashboard, for links in notifications (e.g. https://sentinel.example.com).
    public_url: str | None = None

    # Syslog lines carry no year or zone (RFC 3164); they are read in this zone.
    syslog_tz: str = "UTC"
    # Prometheus port for the worker and syslog processes (the API serves /metrics itself).
    metrics_port: int = 9100
    # Timestamps further than this from the server clock are clamped (the original is kept).
    max_clock_skew_minutes: int = 10
    max_event_age_days: int = 7
    # Wait this long after a bucket closes before scoring it, so late events are counted.
    anomaly_grace_seconds: int = 60

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @model_validator(mode="after")
    def _production_secrets(self) -> Self:
        if self.is_production:
            secret = self.jwt_secret
            if len(secret) < 32 or secret.startswith(("change-me", "generate-with")):
                raise ValueError(
                    "SENTINEL_JWT_SECRET must be a random value of at least 32 characters "
                    "in production (openssl rand -hex 32)"
                )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
