"""Health check endpoint with live PostgreSQL connectivity and operational metrics."""

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from src.config import Settings, get_settings
from src.database.connection import check_database_health

router = APIRouter(tags=["Health"])


class HealthResponse(BaseModel):
    """Structured health check response."""

    status: str
    service: str
    version: str
    environment: str
    database: str
    storage_mode: str
    auth_enabled: bool = False
    metrics: dict[str, Any] = Field(default_factory=dict)
    retention_scheduler: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime


@router.get("/health", response_model=HealthResponse, summary="Service health check")
def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return current service health status, metadata, PostgreSQL status, and metrics."""
    from src.api.routes.evaluations import get_evaluation_service
    from src.main import get_retention_scheduler

    db_ok, db_detail = check_database_health(settings)
    eval_metrics = get_evaluation_service().get_performance_metrics()
    scheduler = get_retention_scheduler()
    scheduler_status = (
        scheduler.get_status()
        if scheduler is not None
        else {
            "enabled": settings.retention_schedule_enabled,
            "running": False,
            "retention_days": settings.retention_days,
            "interval_seconds": settings.retention_interval_seconds,
        }
    )

    return HealthResponse(
        status="healthy" if db_ok else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        database=db_detail,
        storage_mode="postgresql",
        auth_enabled=settings.auth_enabled,
        metrics={
            "conversations_processed": eval_metrics.get("conversations_processed", 0),
            "total_evaluations": eval_metrics.get("total_evaluations", 0),
            "violation_counts": eval_metrics.get("violation_counts", {}),
            "total_evaluator_failures": eval_metrics.get("total_evaluator_failures", 0),
            "avg_latency_ms": eval_metrics.get("avg_latency_ms", 0.0),
            "database_health": eval_metrics.get("database_health", "unknown"),
        },
        retention_scheduler=scheduler_status,
        timestamp=datetime.now(timezone.utc),
    )
