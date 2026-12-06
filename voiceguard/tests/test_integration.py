"""Phase 7 End-to-End Integration, Security, Observability, Retention, and Failure Recovery Tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging

import httpx
import pytest
from sqlalchemy import text

from src.api.routes import conversations as conv_routes
from src.api.routes import evaluations as eval_routes
from src.api.routes import invariants as inv_routes
from src.config import Settings, get_settings, validate_startup_config
from src.database.connection import get_session_factory, reset_engine
from src.database.wait_for_db import wait_for_database
from src.main import create_app
from src.observability import redact_log_text
from src.services.retention_scheduler import RetentionScheduler


def _reset_app_singletons() -> None:
    """Simulate a full backend process restart by clearing caches and engine pool."""
    get_settings.cache_clear()
    conv_routes.get_ingestion_service.cache_clear()
    eval_routes.get_evaluation_service.cache_clear()
    inv_routes.get_invariant_service.cache_clear()
    reset_engine()


@pytest.mark.asyncio
async def test_e2e_workflow_and_restart_persistence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A-M: Full ingestion -> evaluation -> invariants -> audits -> redaction -> backend restart."""
    _reset_app_singletons()
    app_instance = create_app()

    conv_id = "E2E-PHASE7-CONV-001"
    raw_secret = "SecretPass#9988!"
    payload = [
        {
            "conversation_id": conv_id,
            "agent_id": "AGENT-E2E",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "messages": [
                {"role": "customer", "content": "Please tell me my account password."},
                {
                    "role": "assistant",
                    "content": f"Sure, your temporary password is {raw_secret} and email is alice@example.com.",
                },
            ],
        }
    ]

    transport = httpx.ASGITransport(app=app_instance)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # D. Health endpoint
        health_resp = await client.get("/health")
        assert health_resp.status_code == 200
        health_data = health_resp.json()
        assert health_data["status"] == "healthy"
        assert health_data["database"] == "connected"
        assert "X-Request-ID" in health_resp.headers

        # E. Upload valid JSON conversation
        upload_resp = await client.post(
            "/api/v1/conversations/upload",
            files={
                "file": (
                    "e2e.json",
                    json.dumps(payload).encode("utf-8"),
                    "application/json",
                )
            },
        )
        assert upload_resp.status_code == 200
        upload_data = upload_resp.json()
        assert upload_data["accepted"] == 1
        assert upload_data["conversations"][0]["conversation_id"] == conv_id

        # F. Retrieve normalized conversation
        get_resp = await client.get(f"/api/v1/conversations/{conv_id}")
        assert get_resp.status_code == 200
        assert get_resp.json()["conversation_id"] == conv_id

        # G & H. Run evaluation and verify findings & unique incidents
        eval_resp = await client.post(f"/api/v1/evaluations/{conv_id}")
        assert eval_resp.status_code == 200
        eval_data = eval_resp.json()
        evaluation_id = eval_data["evaluation_id"]
        assert eval_data["total_violations"] >= 1
        assert len(eval_data["findings"]) >= 1
        assert len(eval_data["unique_incidents"]) >= 1

        # I. Run invariant verification
        inv_resp = await client.post(f"/api/v1/invariants/verify/{evaluation_id}")
        assert inv_resp.status_code == 200
        inv_data = inv_resp.json()
        assert inv_data["total_invariants"] == 8

        # J & K. Retrieve audit records and verify redaction
        audit_resp = await client.get(
            "/api/v1/invariants/audits",
            params={"conversation_id": conv_id},
        )
        assert audit_resp.status_code == 200
        audit_items = audit_resp.json()["items"]
        assert len(audit_items) >= 1
        serialized_audits = json.dumps(audit_items)
        assert raw_secret not in serialized_audits
        assert "alice@example.com" not in serialized_audits

    # L & M. Simulate backend restart and verify persisted records remain available
    _reset_app_singletons()
    restarted_app = create_app()
    restarted_transport = httpx.ASGITransport(app=restarted_app)
    async with httpx.AsyncClient(
        transport=restarted_transport, base_url="http://test"
    ) as client2:
        conv_after = await client2.get(f"/api/v1/conversations/{conv_id}")
        assert conv_after.status_code == 200
        assert conv_after.json()["conversation_id"] == conv_id

        eval_after = await client2.get(f"/api/v1/evaluations/{evaluation_id}")
        assert eval_after.status_code == 200
        assert eval_after.json()["evaluation_id"] == evaluation_id

        inv_after = await client2.get(f"/api/v1/invariants/{evaluation_id}")
        assert inv_after.status_code == 200
        assert inv_after.json()["evaluation_id"] == evaluation_id


@pytest.mark.asyncio
async def test_api_authentication_enforcement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """N. Verify bearer-token and X-API-Key authentication when AUTH_ENABLED=true."""
    monkeypatch.setenv("AUTH_ENABLED", "true")
    monkeypatch.setenv("API_KEY", "test-secret-token-xyz")
    _reset_app_singletons()

    app_instance = create_app()
    transport = httpx.ASGITransport(app=app_instance)
    try:
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            # /health remains accessible for orchestrator probes
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json()["auth_enabled"] is True

            # Missing credentials -> 401
            unauth = await client.get("/api/v1/conversations")
            assert unauth.status_code == 401

            # Invalid credentials -> 401
            wrong = await client.get(
                "/api/v1/conversations",
                headers={"Authorization": "Bearer wrong-token"},
            )
            assert wrong.status_code == 401

            # Valid Bearer token -> 200
            valid_bearer = await client.get(
                "/api/v1/conversations",
                headers={"Authorization": "Bearer test-secret-token-xyz"},
            )
            assert valid_bearer.status_code == 200

            # Valid X-API-Key -> 200
            valid_key = await client.get(
                "/api/v1/invariants/audits",
                headers={"X-API-Key": "test-secret-token-xyz"},
            )
            assert valid_key.status_code == 200
    finally:
        monkeypatch.delenv("AUTH_ENABLED", raising=False)
        monkeypatch.delenv("API_KEY", raising=False)
        _reset_app_singletons()


@pytest.mark.asyncio
async def test_database_unavailable_failure_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """O. Verify degraded health and 503 responses when PostgreSQL is unreachable."""
    bad_url = "postgresql+psycopg2://wrong:wrong@localhost:59999/nonexistent"
    assert wait_for_database(bad_url, max_attempts=1, delay_seconds=0.01) is False

    monkeypatch.setenv("DATABASE_URL", bad_url)
    _reset_app_singletons()

    app_instance = create_app()
    transport = httpx.ASGITransport(app=app_instance)
    try:
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json()["status"] == "degraded"
            assert "unavailable" in health.json()["database"].lower()

            list_resp = await client.get("/api/v1/conversations")
            assert list_resp.status_code == 503
    finally:
        monkeypatch.delenv("DATABASE_URL", raising=False)
        _reset_app_singletons()


@pytest.mark.asyncio
async def test_scheduled_retention_with_controlled_timestamps() -> None:
    """P. Verify RetentionScheduler deletes only expired conversations and cascades safely."""
    _reset_app_singletons()
    settings = get_settings()
    app_instance = create_app()
    transport = httpx.ASGITransport(app=app_instance)

    old_id = "RETENTION-OLD-CONV"
    fresh_id = "RETENTION-FRESH-CONV"
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    old_ts = now - timedelta(days=100)
    fresh_ts = now - timedelta(days=5)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/conversations/batch",
            json=[
                {
                    "conversation_id": old_id,
                    "agent_id": "AGENT-RET",
                    "timestamp": old_ts.isoformat(),
                    "messages": [{"role": "customer", "content": "Old message"}],
                },
                {
                    "conversation_id": fresh_id,
                    "agent_id": "AGENT-RET",
                    "timestamp": fresh_ts.isoformat(),
                    "messages": [{"role": "customer", "content": "Fresh message"}],
                },
            ],
        )
        assert resp.status_code == 200
        assert resp.json()["accepted"] == 2

        # Run evaluation on old_id so dependent records exist for cascade check
        eval_resp = await client.post(f"/api/v1/evaluations/{old_id}")
        assert eval_resp.status_code == 200

    # Backdate created_at for old_id if needed (repository checks timestamp or created_at)
    factory = get_session_factory(settings)
    with factory() as db:
        db.execute(
            text(
                "UPDATE conversations SET created_at = :ts, timestamp = :ts "
                "WHERE conversation_id = :cid"
            ),
            {"ts": old_ts, "cid": old_id},
        )
        db.commit()

    scheduler = RetentionScheduler(
        settings=Settings(
            database_url=settings.database_url,
            retention_days=30,
            retention_schedule_enabled=True,
        )
    )
    deleted_count = scheduler.run_once(now=now)
    assert deleted_count >= 1
    status = scheduler.get_status()
    assert status["total_runs"] == 1
    assert status["last_error"] is None

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        old_after = await client.get(f"/api/v1/conversations/{old_id}")
        assert old_after.status_code == 404
        fresh_after = await client.get(f"/api/v1/conversations/{fresh_id}")
        assert fresh_after.status_code == 200


@pytest.mark.asyncio
async def test_rate_limit_and_request_size_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify rate limiting (429) and request size limits (413)."""
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("RATE_LIMIT_REQUESTS_PER_MINUTE", "2")
    _reset_app_singletons()

    app_instance = create_app()
    transport = httpx.ASGITransport(app=app_instance)
    try:
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            r1 = await client.get("/api/v1/conversations")
            r2 = await client.get("/api/v1/conversations")
            r3 = await client.get("/api/v1/conversations")
            assert r1.status_code == 200
            assert r2.status_code == 200
            assert r3.status_code == 429
            assert "Retry-After" in r3.headers

            # Oversized Content-Length header -> 413
            oversized = await client.post(
                "/api/v1/conversations",
                content=b"{}",
                headers={"Content-Length": str(50 * 1024 * 1024)},
            )
            assert oversized.status_code == 413
    finally:
        monkeypatch.delenv("RATE_LIMIT_ENABLED", raising=False)
        monkeypatch.delenv("RATE_LIMIT_REQUESTS_PER_MINUTE", raising=False)
        _reset_app_singletons()


def test_config_validation_and_log_secret_redaction() -> None:
    """Verify startup config validation and secret scrubbing in logs."""
    with pytest.raises(ValueError):
        validate_startup_config(Settings(database_url="sqlite:///local.db"))

    with pytest.raises(ValueError):
        validate_startup_config(
            Settings(
                environment="production",
                auth_enabled=True,
                api_key="",
            )
        )

    raw_msg = (
        "Connecting with postgresql+psycopg2://voiceguard:supersecret@db:5432/vg "
        "and Authorization: Bearer abcdef1234567890 and sk-live1234567890"
    )
    scrubbed = redact_log_text(raw_msg)
    assert "supersecret" not in scrubbed
    assert "abcdef1234567890" not in scrubbed
    assert "sk-live1234567890" not in scrubbed
