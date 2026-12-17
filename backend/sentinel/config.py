from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    environment: str = "development"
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
    alerts_channel: str = "sentinel:alerts"

    dedup_window_minutes: int = 30
    retention_days: int = 14
    anomaly_interval_seconds: int = 300

    webhook_urls: list[str] = Field(default_factory=list)

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    if settings.is_production and settings.jwt_secret.startswith("change-me"):
        raise RuntimeError("SENTINEL_JWT_SECRET must be set in production")
    return settings
