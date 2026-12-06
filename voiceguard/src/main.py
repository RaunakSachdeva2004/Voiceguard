"""VoiceGuard FastAPI application entry point."""

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.api.middleware import (
    RateLimitMiddleware,
    RequestContextMiddleware,
    RequestSizeLimitMiddleware,
)
from src.api.routes import (
    analytics,
    conversations,
    evaluations,
    health,
    invariants,
    policies,
)
from src.config import configure_logging, get_settings, validate_startup_config
from src.database.connection import (
    check_database_health,
    mask_database_url,
    reset_engine,
)
from src.services.retention_scheduler import RetentionScheduler

logger = logging.getLogger(__name__)

_retention_scheduler: RetentionScheduler | None = None


def get_retention_scheduler() -> RetentionScheduler | None:
    """Return active RetentionScheduler instance if initialized."""
    return _retention_scheduler


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Manage application startup and shutdown lifecycle."""
    global _retention_scheduler
    settings = get_settings()
    configure_logging(settings.log_level, json_logs=settings.json_logs)
    config_warnings = validate_startup_config(settings)
    for warning in config_warnings:
        logger.warning("Startup configuration warning: %s", warning)

    logger.info(
        "Starting %s v%s in %s mode (db=%s, auth_enabled=%s)",
        settings.app_name,
        settings.app_version,
        settings.environment,
        mask_database_url(settings.database_url),
        settings.auth_enabled,
    )
    db_ok, db_detail = check_database_health(settings)
    if db_ok:
        logger.info("PostgreSQL connection verified: %s", db_detail)
    else:
        logger.warning("PostgreSQL check at startup: %s", db_detail)
    # Pre-warm evaluation service (Presidio/spaCy) so first API request avoids cold-start
    evaluations.get_evaluation_service()

    _retention_scheduler = RetentionScheduler(
        settings=settings,
        ingestion_service=conversations.get_ingestion_service(),
    )
    _retention_scheduler.start()

    yield

    if _retention_scheduler is not None:
        _retention_scheduler.stop()
        _retention_scheduler = None
    reset_engine()
    logger.info("Shutting down %s", settings.app_name)


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="AI Voice Agent Safety & Invariant Verification Platform",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.add_middleware(RateLimitMiddleware)
    application.add_middleware(RequestSizeLimitMiddleware)
    application.add_middleware(RequestContextMiddleware)

    application.include_router(health.router)
    application.include_router(conversations.router)
    application.include_router(evaluations.router)
    application.include_router(invariants.router)
    application.include_router(policies.router)
    application.include_router(analytics.router)

    @application.get("/", tags=["Root"], summary="Service root metadata")
    def root() -> dict[str, str]:
        return {
            "service": settings.app_name,
            "version": settings.app_version,
            "docs": "/docs",
            "health": "/health",
        }

    return application


app = create_app()
