"""Pytest configuration, Windows sandbox-safe asyncio loop, and isolated PostgreSQL test DB."""

import asyncio
import os
from pathlib import Path
import socket
import sys
from urllib.parse import urlsplit, urlunsplit

from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
import pytest
from sqlalchemy import create_engine, text

if sys.platform == "win32":
    import _overlapped

    class _IocpProactorEventLoop(asyncio.ProactorEventLoop):
        """ProactorEventLoop using IOCP PostQueuedCompletionStatus for self-wakeup.

        Python's default ProactorEventLoop._make_self_pipe() calls
        socket.socketpair(), which opens a 127.0.0.1 TCP socket and blocks
        indefinitely in lsock.accept() when loopback networking is restricted.
        """

        def _make_self_pipe(self) -> None:
            self._ssock = None
            # BaseProactorEventLoop.__init__ passes self._csock.fileno() to
            # signal.set_wakeup_fd(); an unbound UDP socket provides a valid fd
            # without performing a loopback TCP connect/accept.
            self._csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._csock.setblocking(False)
            self._wakeup_ov = _overlapped.Overlapped(0)

        def _close_self_pipe(self) -> None:
            self._self_reading_future = None
            if self._csock is not None:
                self._csock.close()
                self._csock = None

        def _loop_self_reading(self, f=None) -> None:
            return

        def _write_to_self(self) -> None:
            proactor = getattr(self, "_proactor", None)
            iocp = getattr(proactor, "_iocp", None)
            if iocp is not None:
                try:
                    _overlapped.PostQueuedCompletionStatus(
                        iocp, 0, 0, self._wakeup_ov.address
                    )
                except OSError:
                    pass

    class _IocpEventLoopPolicy(asyncio.DefaultEventLoopPolicy):
        """Event loop policy returning _IocpProactorEventLoop on Windows."""

        def new_event_loop(self) -> asyncio.AbstractEventLoop:
            return _IocpProactorEventLoop()

    asyncio.set_event_loop_policy(_IocpEventLoopPolicy())


DEFAULT_TEST_DB_URL = (
    "postgresql+psycopg2://voiceguard:voiceguard@localhost:5432/voiceguard_test"
)


def _ensure_isolated_test_database(test_db_url: str) -> None:
    """Create the isolated test database if it does not already exist."""
    parts = urlsplit(test_db_url)
    db_name = parts.path.lstrip("/") or "voiceguard_test"
    if not db_name.endswith("_test"):
        raise RuntimeError(
            f"Refusing to run tests against non-test database '{db_name}'."
        )
    admin_url = urlunsplit((parts.scheme, parts.netloc, "/postgres", "", ""))
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :name"),
                {"name": db_name},
            ).scalar_one_or_none()
            if not exists:
                conn.execute(text(f'CREATE DATABASE "{db_name}"'))
    finally:
        admin_engine.dispose()


@pytest.fixture(scope="session", autouse=True)
def isolated_postgresql_database() -> str:
    """Configure an isolated PostgreSQL test database and run Alembic migrations."""
    test_url = os.getenv("TEST_DATABASE_URL", DEFAULT_TEST_DB_URL)
    os.environ["DATABASE_URL"] = test_url

    _ensure_isolated_test_database(test_url)

    from src.config import get_settings
    from src.database.connection import reset_engine

    get_settings.cache_clear()
    reset_engine()

    project_root = Path(__file__).resolve().parent.parent
    alembic_cfg = AlembicConfig(str(project_root / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(project_root / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", test_url)
    alembic_command.upgrade(alembic_cfg, "head")

    # Clean all test tables at the start of the session so re-runs are deterministic
    engine = create_engine(test_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "TRUNCATE TABLE audit_records, invariant_results, unique_incidents, "
                    "findings, evaluations, conversations, agents RESTART IDENTITY CASCADE"
                )
            )
    finally:
        engine.dispose()

    yield test_url

    reset_engine()
