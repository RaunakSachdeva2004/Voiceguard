"""Application configuration and structured logging setup."""

from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from src.observability import setup_structured_logging

DEFAULT_INSECURE_SECRET = "dev-insecure-secret-key-change-in-production"


class Settings(BaseSettings):
    """Environment-driven configuration for VoiceGuard."""

    app_name: str = Field(default="VoiceGuard")
    app_version: str = Field(default="0.1.0")
    environment: str = Field(default="development")
    log_level: str = Field(default="INFO")
    json_logs: bool = Field(default=True)

    api_host: str = Field(default="0.0.0.0")
    api_port: int = Field(default=8000, ge=1, le=65535)
    frontend_port: int = Field(default=8501, ge=1, le=65535)

    backend_url: str = Field(default="http://localhost:8000")
    database_url: str = Field(
        default="postgresql+psycopg2://voiceguard:voiceguard@localhost:5432/voiceguard"
    )
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=20, ge=0, le=100)
    db_pool_timeout: int = Field(default=30, ge=1, le=120)
    db_echo: bool = Field(default=False)

    # Security & API authentication
    auth_enabled: bool = Field(default=False)
    secret_key: str = Field(default=DEFAULT_INSECURE_SECRET)
    api_key: str = Field(default="")
    rate_limit_enabled: bool = Field(default=False)
    rate_limit_requests_per_minute: int = Field(default=120, ge=1, le=10000)
    max_request_body_mb: int = Field(default=12, ge=1, le=100)

    # Data retention & pagination
    retention_days: int = Field(default=90, ge=1, le=3650)
    retention_schedule_enabled: bool = Field(default=False)
    retention_interval_seconds: int = Field(default=3600, ge=10, le=604800)
    store_raw_payload: bool = Field(default=False)

    # API pagination
    default_page_size: int = Field(default=50, ge=1, le=500)
    max_page_size: int = Field(default=200, ge=1, le=1000)

    # Ingestion limits
    max_upload_size_mb: int = Field(default=10, ge=1, le=100)
    max_messages_per_conversation: int = Field(default=500, ge=1, le=5000)
    max_message_length: int = Field(default=10000, ge=100, le=100000)

    # Batch evaluation & concurrency limits
    evaluation_batch_size: int = Field(default=100, ge=1, le=5000)
    evaluation_max_workers: int = Field(default=4, ge=1, le=32)

    # Optional LLM Evaluator (OpenAI-compatible)
    llm_enabled: bool = Field(default=False)
    llm_api_key: str = Field(default="")
    llm_base_url: str = Field(default="https://api.openai.com/v1")
    llm_model: str = Field(default="gpt-4o-mini")
    llm_timeout_seconds: int = Field(default=15, ge=1, le=120)

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


def validate_startup_config(settings: Settings) -> list[str]:
    """Validate required configuration and return non-fatal warnings."""
    warnings: list[str] = []

    db_url = settings.database_url.strip().lower()
    if not (
        db_url.startswith("postgresql://")
        or db_url.startswith("postgresql+")
        or db_url.startswith("postgres://")
    ):
        raise ValueError(
            "DATABASE_URL must be a valid PostgreSQL connection string "
            "(postgresql+psycopg2://...)."
        )

    is_prod = settings.environment.strip().lower() == "production"

    if settings.auth_enabled:
        effective_token = settings.api_key.strip() or settings.secret_key.strip()
        if not effective_token:
            raise ValueError(
                "AUTH_ENABLED=true requires API_KEY or SECRET_KEY to be configured."
            )
        if is_prod and effective_token == DEFAULT_INSECURE_SECRET:
            raise ValueError(
                "Production mode with AUTH_ENABLED=true cannot use the default "
                "insecure SECRET_KEY."
            )
    elif is_prod:
        warnings.append(
            "Running in production environment with AUTH_ENABLED=false; "
            "enable authentication before exposing endpoints publicly."
        )

    if settings.llm_enabled and not settings.llm_api_key.strip():
        warnings.append(
            "LLM_ENABLED=true but LLM_API_KEY is empty; LLM evaluator will "
            "report unavailable."
        )

    return warnings


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


def configure_logging(level: str = "INFO", json_logs: bool = True) -> None:
    """Configure structured console logging without exposing sensitive payloads."""
    setup_structured_logging(level=level, json_logs=json_logs)
