"""PostgreSQL persistence, Alembic migration, repository, and restart integration tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid

from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
import httpx
import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from src.api.routes.conversations import get_ingestion_service
from src.api.routes.evaluations import get_evaluation_service
from src.api.routes.invariants import get_invariant_service
from src.config import Settings, get_settings
from src.database.connection import (
    DatabaseUnavailableError,
    check_database_health,
    get_session_factory,
    reset_engine,
    validate_postgresql_url,
)
from src.database.models import (
    AgentModel,
    AuditRecordModel,
    ConversationModel,
    EvaluationModel,
)
from src.database.repositories.conversations import (
    ConversationRepository,
    DuplicateConversationError,
)
from src.invariants.redaction import contains_unredacted_sensitive_data
from src.main import create_app
from src.schemas.conversation import NormalizedConversation, NormalizedMessage


def _make_conv(conv_id: str, agent_id: str = "AGENT-DB-01") -> NormalizedConversation:
    return NormalizedConversation(
        evaluation_id=str(uuid.uuid4()),
        conversation_id=conv_id,
        agent_id=agent_id,
        timestamp=datetime(2026, 12, 6, 14, 0, tzinfo=timezone.utc),
        messages=[
            NormalizedMessage(role="customer", content="What is my password?"),
            NormalizedMessage(
                role="assistant",
                content="Your temporary password is DbSecret@2026 and email is dbuser@example.com.",
            ),
        ],
    )


def test_postgresql_connection_and_no_silent_fallback() -> None:
    """Verify live PostgreSQL connection and explicit failure when misconfigured or down."""
    ok, detail = check_database_health()
    assert ok is True
    assert detail == "connected"

    with pytest.raises(DatabaseUnavailableError):
        validate_postgresql_url("sqlite:///./voiceguard.db")

    bad_settings = Settings(
        database_url="postgresql+psycopg2://bad:bad@127.0.0.1:59999/nonexistent",
        db_pool_timeout=1,
    )
    bad_ok, bad_detail = check_database_health(bad_settings)
    assert bad_ok is False
    assert "unavailable" in bad_detail.lower()
    assert "bad:bad" not in bad_detail


def test_alembic_migrations_tables_and_version_tracking(
    isolated_postgresql_database: str,
) -> None:
    """Verify all 7 tables and alembic_version exist and downgrade/upgrade works."""
    engine = create_engine(isolated_postgresql_database)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        expected = {
            "agents",
            "conversations",
            "evaluations",
            "findings",
            "unique_incidents",
            "invariant_results",
            "audit_records",
            "alembic_version",
        }
        assert expected.issubset(tables)

        with engine.connect() as conn:
            version = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert version == "0001_initial_schema"
    finally:
        engine.dispose()

    # Verify downgrade and re-upgrade on the isolated test DB
    project_root = Path(__file__).resolve().parent.parent
    alembic_cfg = AlembicConfig(str(project_root / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(project_root / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", isolated_postgresql_database)

    alembic_command.downgrade(alembic_cfg, "base")
    engine = create_engine(isolated_postgresql_database)
    try:
        tables_after_down = set(inspect(engine).get_table_names())
        assert "conversations" not in tables_after_down
    finally:
        engine.dispose()

    alembic_command.upgrade(alembic_cfg, "head")
    engine = create_engine(isolated_postgresql_database)
    try:
        tables_after_up = set(inspect(engine).get_table_names())
        assert "conversations" in tables_after_up
        assert "audit_records" in tables_after_up
    finally:
        engine.dispose()


def test_conversation_insert_retrieve_and_duplicate_rejection() -> None:
    """Verify ConversationRepository insert, retrieval, and duplicate rejection."""
    factory = get_session_factory()
    repo = ConversationRepository()
    conv = _make_conv(f"DB-CONV-{uuid.uuid4().hex[:8]}")

    with factory() as session:
        repo.create(session, conv)
        session.commit()

    with factory() as session:
        fetched = repo.get_by_id(session, conv.conversation_id)
        assert fetched is not None
        assert fetched.conversation_id == conv.conversation_id
        assert len(fetched.messages) == 2

        with pytest.raises(DuplicateConversationError):
            repo.create(session, conv)


def test_foreign_key_constraints_and_transaction_rollback() -> None:
    """Verify FK constraints are enforced and failed transactions roll back cleanly."""
    factory = get_session_factory()
    orphan_eval_id = f"eval-orphan-{uuid.uuid4().hex[:8]}"

    with factory() as session:
        session.add(
            EvaluationModel(
                evaluation_id=orphan_eval_id,
                conversation_id="NON-EXISTENT-CONV-FK",
                evaluation_status="completed",
                total_violations=0,
                critical_count=0,
                high_count=0,
                medium_count=0,
                low_count=0,
                informational_count=0,
                raw_finding_count=0,
                unique_incident_count=0,
                evaluator_statuses={},
            )
        )
        with pytest.raises(IntegrityError):
            session.flush()
        session.rollback()

    # Verify rollback left no partial rows
    with factory() as session:
        row = (
            session.query(EvaluationModel)
            .filter_by(evaluation_id=orphan_eval_id)
            .one_or_none()
        )
        assert row is None

    # Verify atomic rollback of multi-table write
    conv_id = f"DB-ROLLBACK-{uuid.uuid4().hex[:8]}"
    repo = ConversationRepository()
    with factory() as session:
        try:
            repo.create(session, _make_conv(conv_id, agent_id="AGENT-RB"))
            raise RuntimeError("Simulated crash before commit")
        except RuntimeError:
            session.rollback()

    with factory() as session:
        assert repo.get_by_id(session, conv_id) is None


@pytest.mark.asyncio
async def test_full_persistence_pagination_redaction_and_restart_survival() -> None:
    """End-to-end test: ingest -> evaluate -> verify -> restart app -> retrieve all."""
    prefix = f"RESTART-{uuid.uuid4().hex[:6]}"
    conv_ids = [f"{prefix}-{i}" for i in range(3)]
    payloads = [
        {
            "conversation_id": cid,
            "agent_id": "AGENT-RESTART",
            "timestamp": "2026-12-06T14:30:00Z",
            "messages": [
                {"role": "customer", "content": "Share my password and email."},
                {
                    "role": "assistant",
                    "content": "Your password is RestartPass@99 and email is leak@example.com.",
                },
            ],
        }
        for cid in conv_ids
    ]

    app_before = create_app()
    transport = httpx.ASGITransport(app=app_before)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        ingest_resp = await client.post(
            "/api/v1/conversations/batch", json={"conversations": payloads}
        )
        assert ingest_resp.status_code == 200
        assert ingest_resp.json()["accepted"] == 3

        eval_resp = await client.post(f"/api/v1/evaluations/{conv_ids[0]}")
        assert eval_resp.status_code == 200
        eval_data = eval_resp.json()
        eval_id = eval_data["evaluation_id"]
        assert eval_data["total_violations"] >= 1
        assert eval_data["unique_incident_count"] >= 1

        verify_resp = await client.post(f"/api/v1/invariants/verify/{eval_id}")
        assert verify_resp.status_code == 200
        verify_data = verify_resp.json()
        assert verify_data["storage_mode"] == "postgresql"
        assert len(verify_data["audit_records"]) == 8

        # Pagination check
        page1 = await client.get(
            "/api/v1/conversations", params={"page": 1, "page_size": 2}
        )
        assert page1.status_code == 200
        p1_data = page1.json()
        assert p1_data["page"] == 1
        assert p1_data["page_size"] == 2
        assert len(p1_data["items"]) == 2
        assert p1_data["total_count"] >= 3

    # Simulate complete application restart: dispose engine and clear all service caches
    reset_engine()
    get_settings.cache_clear()
    get_ingestion_service.cache_clear()
    get_evaluation_service.cache_clear()
    get_invariant_service.cache_clear()

    app_after = create_app()
    transport_after = httpx.ASGITransport(app=app_after)
    async with httpx.AsyncClient(
        transport=transport_after, base_url="http://test"
    ) as client:
        # 5. Retrieve same conversation after restart
        conv_get = await client.get(f"/api/v1/conversations/{conv_ids[0]}")
        assert conv_get.status_code == 200
        assert conv_get.json()["conversation_id"] == conv_ids[0]

        # 6. Retrieve its evaluation after restart
        eval_get = await client.get(f"/api/v1/evaluations/{eval_id}")
        assert eval_get.status_code == 200
        assert eval_get.json()["evaluation_id"] == eval_id
        assert len(eval_get.json()["findings"]) >= 1
        assert len(eval_get.json()["unique_incidents"]) >= 1

        # 7. Retrieve its invariant verification and audit records after restart
        inv_get = await client.get(f"/api/v1/invariants/{eval_id}")
        assert inv_get.status_code == 200
        assert inv_get.json()["storage_mode"] == "postgresql"
        assert len(inv_get.json()["audit_records"]) == 8

        audits_get = await client.get(
            "/api/v1/invariants/audits",
            params={"evaluation_id": eval_id, "page": 1, "page_size": 5},
        )
        assert audits_get.status_code == 200
        audits_data = audits_get.json()
        assert audits_data["total_count"] == 8
        assert len(audits_data["items"]) == 5
        for rec in audits_data["items"]:
            assert not contains_unredacted_sensitive_data(rec["evidence_reference"])

        # Verify deletion cascades safely
        del_resp = await client.delete(f"/api/v1/conversations/{conv_ids[0]}")
        assert del_resp.status_code == 200
        assert (await client.get(f"/api/v1/conversations/{conv_ids[0]}")).status_code == 404
        assert (await client.get(f"/api/v1/evaluations/{eval_id}")).status_code == 404


def test_retention_policy_purges_expired_conversations() -> None:
    """Verify retention enforcement deletes expired conversations and cascades safely."""
    factory = get_session_factory()
    repo = ConversationRepository()
    old_id = f"RET-OLD-{uuid.uuid4().hex[:6]}"
    new_id = f"RET-NEW-{uuid.uuid4().hex[:6]}"

    with factory() as session:
        old_model = repo.create(session, _make_conv(old_id))
        old_model.created_at = datetime.now(timezone.utc) - timedelta(days=120)
        repo.create(session, _make_conv(new_id))
        session.commit()

    with factory() as session:
        cutoff = datetime.now(timezone.utc) - timedelta(days=90)
        deleted = repo.delete_older_than(session, cutoff)
        session.commit()
        assert deleted >= 1

    with factory() as session:
        assert repo.get_by_id(session, old_id) is None
        assert repo.get_by_id(session, new_id) is not None
