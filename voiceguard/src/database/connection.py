"""PostgreSQL connection management, session factory, and FastAPI dependency injection."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
import logging
import threading
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from src.config import Settings, get_settings

logger = logging.getLogger(__name__)


class DatabaseUnavailableError(RuntimeError):
    """Raised when PostgreSQL cannot be reached or is misconfigured."""


def mask_database_url(url: str) -> str:
    """Return a credential-safe database URL for logs and diagnostics."""
    try:
        parts = urlsplit(url)
        if parts.password is None:
            return url
        username = parts.username or ""
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        netloc = f"{username}:***@{host}{port}" if username else f"***@{host}{port}"
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except Exception:  # noqa: BLE001
        return "<masked-database-url>"


def validate_postgresql_url(database_url: str) -> None:
    """Ensure the configured database URL targets PostgreSQL."""
    normalized = database_url.strip().lower()
    if not (
        normalized.startswith("postgresql://")
        or normalized.startswith("postgresql+")
        or normalized.startswith("postgres://")
    ):
        raise DatabaseUnavailableError(
            "VoiceGuard requires a PostgreSQL DATABASE_URL (postgresql+psycopg2://...). "
            "In-memory fallback is disabled."
        )


def create_db_engine(settings: Settings | None = None) -> Engine:
    """Create a SQLAlchemy 2.x Engine configured for PostgreSQL."""
    cfg = settings or get_settings()
    validate_postgresql_url(cfg.database_url)
    return create_engine(
        cfg.database_url,
        pool_pre_ping=True,
        pool_size=cfg.db_pool_size,
        max_overflow=cfg.db_max_overflow,
        pool_timeout=cfg.db_pool_timeout,
        echo=cfg.db_echo,
        future=True,
    )


_lock = threading.Lock()
_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_configured_url: str | None = None


def get_engine(settings: Settings | None = None) -> Engine:
    """Return the singleton SQLAlchemy Engine, creating it on first use."""
    global _engine, _session_factory, _configured_url
    cfg = settings or get_settings()
    with _lock:
        if _engine is None or _configured_url != cfg.database_url:
            if _engine is not None:
                _engine.dispose()
            _engine = create_db_engine(cfg)
            _session_factory = sessionmaker(
                bind=_engine,
                autocommit=False,
                autoflush=False,
                expire_on_commit=False,
                class_=Session,
            )
            _configured_url = cfg.database_url
            logger.info(
                "Initialized PostgreSQL engine for %s",
                mask_database_url(cfg.database_url),
            )
        return _engine


def get_session_factory(settings: Settings | None = None) -> sessionmaker[Session]:
    """Return the configured sessionmaker bound to the PostgreSQL engine."""
    get_engine(settings)
    assert _session_factory is not None
    return _session_factory


def reset_engine() -> None:
    """Dispose the active engine and clear cached session factory."""
    global _engine, _session_factory, _configured_url
    with _lock:
        if _engine is not None:
            _engine.dispose()
        _engine = None
        _session_factory = None
        _configured_url = None


@contextmanager
def session_scope(settings: Settings | None = None) -> Generator[Session, None, None]:
    """Provide a transactional SQLAlchemy session scope with automatic rollback."""
    factory = get_session_factory(settings)
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_db_session() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a SQLAlchemy Session per request."""
    factory = get_session_factory()
    session = factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def check_database_health(settings: Settings | None = None) -> tuple[bool, str]:
    """Verify live PostgreSQL connectivity via SELECT 1 without exposing credentials."""
    try:
        engine = get_engine(settings)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, "connected"
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        logger.error("PostgreSQL health check failed: %s", type(exc).__name__)
        return False, f"PostgreSQL unavailable ({type(exc).__name__})"
