"""Application configuration and structured logging setup."""

import logging
import sys
from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-driven configuration for VoiceGuard."""

    app_name: str = Field(default="VoiceGuard")
    app_version: str = Field(default="0.1.0")
    environment: str = Field(default="development")
    log_level: str = Field(default="INFO")

    api_host: str = Field(default="0.0.0.0")
    api_port: int = Field(default=8000, ge=1, le=65535)

    backend_url: str = Field(default="http://localhost:8000")
    database_url: str = Field(default="sqlite:///./voiceguard.db")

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


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


def configure_logging(level: str = "INFO") -> None:
    """Configure structured console logging without exposing sensitive payloads."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
        stream=sys.stdout,
        force=True,
    )
