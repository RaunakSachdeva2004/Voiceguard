"""Lightweight optional background scheduler for conversation retention purging."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import threading
import time
from typing import Any

from src.config import Settings
from src.services.ingestion_service import IngestionService

logger = logging.getLogger(__name__)


class RetentionScheduler:
    """Periodically enforces data retention policy in a background thread."""

    def __init__(
        self,
        settings: Settings,
        ingestion_service: IngestionService | None = None,
    ) -> None:
        self._settings = settings
        self._ingestion_service = ingestion_service or IngestionService(settings=settings)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._last_run_at: datetime | None = None
        self._last_deleted_count: int | None = None
        self._last_error: str | None = None
        self._total_runs: int = 0

    @property
    def is_running(self) -> bool:
        """Return True if the background scheduler thread is active."""
        return self._thread is not None and self._thread.is_alive()

    def run_once(self, now: datetime | None = None) -> int:
        """Execute one transactional retention purge cycle and record status."""
        start = time.perf_counter()
        days = self._settings.retention_days
        try:
            deleted = self._ingestion_service.enforce_retention(
                retention_days=days,
                now=now,
            )
            duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
            with self._lock:
                self._last_run_at = now or datetime.now(timezone.utc)
                self._last_deleted_count = deleted
                self._last_error = None
                self._total_runs += 1
            logger.info(
                "Scheduled retention cycle completed: retention_days=%d deleted=%d",
                days,
                deleted,
                extra={
                    "retention_days": days,
                    "deleted_conversations": deleted,
                    "duration_ms": duration_ms,
                },
            )
            return deleted
        except Exception as exc:  # noqa: BLE001
            duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
            with self._lock:
                self._last_run_at = now or datetime.now(timezone.utc)
                self._last_error = type(exc).__name__
                self._total_runs += 1
            logger.error(
                "Scheduled retention cycle failed: %s",
                type(exc).__name__,
                extra={
                    "retention_days": days,
                    "duration_ms": duration_ms,
                    "error_type": type(exc).__name__,
                },
            )
            raise

    def _loop(self) -> None:
        interval = max(10, self._settings.retention_interval_seconds)
        while not self._stop_event.wait(timeout=interval):
            try:
                self.run_once()
            except Exception:  # noqa: BLE001
                # Already logged in run_once; keep scheduler alive for next interval
                continue

    def start(self) -> None:
        """Start the background retention thread if enabled."""
        if not self._settings.retention_schedule_enabled:
            logger.info("Retention scheduler disabled by configuration")
            return
        if self.is_running:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name="voiceguard-retention-scheduler",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Retention scheduler started (retention_days=%d, interval_seconds=%d)",
            self._settings.retention_days,
            self._settings.retention_interval_seconds,
            extra={"retention_days": self._settings.retention_days},
        )

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the background retention thread to stop and wait for exit."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
            logger.info("Retention scheduler stopped")
        self._thread = None

    def get_status(self) -> dict[str, Any]:
        """Return current scheduler configuration and last execution status."""
        with self._lock:
            return {
                "enabled": self._settings.retention_schedule_enabled,
                "running": self.is_running,
                "retention_days": self._settings.retention_days,
                "interval_seconds": self._settings.retention_interval_seconds,
                "total_runs": self._total_runs,
                "last_run_at": self._last_run_at.isoformat() if self._last_run_at else None,
                "last_deleted_count": self._last_deleted_count,
                "last_error": self._last_error,
            }
