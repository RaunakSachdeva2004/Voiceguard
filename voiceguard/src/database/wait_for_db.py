"""Startup readiness check that waits for PostgreSQL before running migrations or API."""

from __future__ import annotations

import logging
import os
import sys
import time

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from src.config import configure_logging, get_settings
from src.database.connection import mask_database_url, validate_postgresql_url

logger = logging.getLogger("voiceguard.wait_for_db")


def wait_for_database(
    database_url: str | None = None,
    max_attempts: int = 30,
    delay_seconds: float = 2.0,
) -> bool:
    """Poll PostgreSQL with SELECT 1 until ready or max_attempts is reached."""
    settings = get_settings()
    url = (database_url or settings.database_url).strip()
    validate_postgresql_url(url)
    masked = mask_database_url(url)

    for attempt in range(1, max_attempts + 1):
        engine = create_engine(url, pool_pre_ping=True, future=True)
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            logger.info("PostgreSQL is ready (%s) on attempt %d", masked, attempt)
            return True
        except SQLAlchemyError as exc:
            logger.warning(
                "Waiting for PostgreSQL (%s) attempt %d/%d: %s",
                masked,
                attempt,
                max_attempts,
                type(exc).__name__,
            )
            if attempt < max_attempts:
                time.sleep(delay_seconds)
        finally:
            engine.dispose()

    logger.error(
        "PostgreSQL did not become ready after %d attempts (%s)",
        max_attempts,
        masked,
    )
    return False


def main() -> int:
    settings = get_settings()
    configure_logging(settings.log_level, json_logs=settings.json_logs)
    max_attempts = int(os.getenv("DB_WAIT_MAX_ATTEMPTS", "30"))
    delay_seconds = float(os.getenv("DB_WAIT_DELAY_SECONDS", "2.0"))
    ok = wait_for_database(
        database_url=settings.database_url,
        max_attempts=max_attempts,
        delay_seconds=delay_seconds,
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
