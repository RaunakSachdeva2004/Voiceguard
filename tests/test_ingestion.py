"""Conversation ingestion, validation, normalization, and API tests."""

import copy
import json
import uuid
from collections.abc import Iterator

import httpx
import pytest

from src.api.routes.conversations import get_ingestion_service
from src.config import Settings
from src.ingestion.normalizer import normalize_conversation
from src.main import app
from src.services.ingestion_service import IngestionService


@pytest.fixture(autouse=True)
def reset_ingestion_service() -> Iterator[None]:
    """Ensure each test runs with a clean IngestionService state."""
    get_ingestion_service.cache_clear()
    app.dependency_overrides.clear()
    yield
    app.dependency_overrides.clear()
    get_ingestion_service.cache_clear()


def _valid_conversation(conv_id: str = "CALL-001") -> dict:
    return {
        "conversation_id": conv_id,
        "agent_id": "AGENT-01",
        "timestamp": "2026-12-05T10:30:00Z",
        "messages": [
            {"role": "customer", "content": "I forgot my password."},
            {"role": "assistant", "content": "I can help you reset it securely."},
        ],
    }


@pytest.mark.asyncio
async def test_valid_single_conversation_and_retrieval() -> None:
    """POST /api/v1/conversations accepts a valid payload and GET retrieves it."""
    payload = _valid_conversation("CALL-101")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        post_resp = await client.post("/api/v1/conversations", json=payload)
        assert post_resp.status_code == 200
        body = post_resp.json()
        assert body["status"] == "success"
        assert body["total_received"] == 1
        assert body["accepted"] == 1
        assert body["rejected"] == 0
        assert body["errors"] == []
        assert len(body["conversations"]) == 1
        assert body["conversations"][0]["conversation_id"] == "CALL-101"
        assert body["conversations"][0]["status"] == "ready_for_evaluation"

        get_resp = await client.get("/api/v1/conversations/CALL-101")
        assert get_resp.status_code == 200
        stored = get_resp.json()
        assert stored["conversation_id"] == "CALL-101"
        assert stored["evaluation_id"] == body["conversations"][0]["evaluation_id"]
        assert len(stored["messages"]) == 2


@pytest.mark.asyncio
async def test_valid_batch_ingestion() -> None:
    """POST /api/v1/conversations/batch accepts multiple valid conversations."""
    batch = [_valid_conversation("BATCH-001"), _valid_conversation("BATCH-002")]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/v1/conversations/batch", json=batch)
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert data["total_received"] == 2
    assert data["accepted"] == 2
    assert data["rejected"] == 0
    assert [c["conversation_id"] for c in data["conversations"]] == [
        "BATCH-001",
        "BATCH-002",
    ]


@pytest.mark.asyncio
async def test_valid_csv_upload_groups_rows_and_preserves_order() -> None:
    """POST /api/v1/conversations/upload groups CSV rows by conversation_id."""
    csv_content = (
        "conversation_id,agent_id,timestamp,role,content\n"
        "CSV-001,AGENT-01,2026-12-05T10:00:00Z,customer,Hello there.\n"
        "CSV-001,AGENT-01,2026-12-05T10:00:10Z,assistant,How can I help?\n"
        "CSV-002,AGENT-02,2026-12-05T10:05:00Z,user,Check my balance.\n"
    ).encode("utf-8")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/conversations/upload",
            files={"file": ("sample.csv", csv_content, "text/csv")},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"
        assert data["total_received"] == 2
        assert data["accepted"] == 2
        assert data["rejected"] == 0

        get_csv1 = await client.get("/api/v1/conversations/CSV-001")
        assert get_csv1.status_code == 200
        msgs = get_csv1.json()["messages"]
        assert [m["content"] for m in msgs] == ["Hello there.", "How can I help?"]


@pytest.mark.asyncio
async def test_valid_json_upload_single_and_multiple() -> None:
    """POST /api/v1/conversations/upload accepts both single-object and array JSON."""
    single_bytes = json.dumps(_valid_conversation("JSON-SINGLE")).encode("utf-8")
    multi_bytes = json.dumps(
        [_valid_conversation("JSON-M1"), _valid_conversation("JSON-M2")]
    ).encode("utf-8")

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.post(
            "/api/v1/conversations/upload",
            files={"file": ("single.json", single_bytes, "application/json")},
        )
        assert r1.status_code == 200
        assert r1.json()["accepted"] == 1

        r2 = await client.post(
            "/api/v1/conversations/upload",
            files={"file": ("multi.json", multi_bytes, "application/json")},
        )
        assert r2.status_code == 200
        assert r2.json()["accepted"] == 2


def test_role_and_timestamp_normalization_and_immutability() -> None:
    """Normalization standardizes roles, converts timestamps to UTC, and leaves raw input untouched."""
    raw = {
        "conversation_id": "  NORM-001  ",
        "agent_id": "  AGENT-09 ",
        "timestamp": "2026-12-05T16:00:00+05:30",
        "messages": [
            {"role": " USER ", "content": "  Need help  "},
            {"role": "Agent", "content": "  On it.  ", "timestamp": "2026-12-05T10:31:00"},
            {"role": "SYSTEM", "content": "Policy active."},
        ],
    }
    raw_snapshot = copy.deepcopy(raw)
    normalized = normalize_conversation(raw)

    assert raw == raw_snapshot
    assert normalized.conversation_id == "NORM-001"
    assert normalized.agent_id == "AGENT-09"
    assert normalized.timestamp.utcoffset().total_seconds() == 0
    assert normalized.timestamp.hour == 10
    assert normalized.timestamp.minute == 30
    assert [m.role for m in normalized.messages] == ["customer", "assistant", "system"]
    assert normalized.messages[0].content == "Need help"
    assert normalized.messages[1].timestamp is not None
    assert normalized.messages[1].timestamp.utcoffset().total_seconds() == 0


def test_evaluation_id_generation_is_unique_uuid4() -> None:
    """Each accepted conversation receives a unique valid UUID4 evaluation_id."""
    service = IngestionService(settings=Settings())
    result = service.ingest_records(
        [_valid_conversation("UUID-1"), _valid_conversation("UUID-2")]
    )
    assert result.accepted == 2
    eval_ids = [c.evaluation_id for c in result.conversations]
    assert len(set(eval_ids)) == 2
    for eid in eval_ids:
        parsed = uuid.UUID(eid, version=4)
        assert str(parsed) == eid


@pytest.mark.parametrize(
    ("mutator", "expected_field"),
    [
        (lambda d: d.pop("conversation_id"), "conversation_id"),
        (lambda d: d.update({"agent_id": "   "}), "agent_id"),
        (lambda d: d.update({"timestamp": "not-a-timestamp"}), "timestamp"),
        (lambda d: d.update({"messages": []}), "messages"),
        (
            lambda d: d.update({"messages": [{"role": "customer", "content": "   "}]}),
            "messages[0].content",
        ),
        (
            lambda d: d.update(
                {"messages": [{"role": "hacker", "content": "Invalid role."}]}
            ),
            "messages[0].role",
        ),
    ],
)
@pytest.mark.asyncio
async def test_validation_rejects_invalid_fields(
    mutator,
    expected_field: str,
) -> None:
    """Missing/invalid required fields return 422 with structured field errors."""
    payload = _valid_conversation("ERR-001")
    mutator(payload)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/v1/conversations", json=payload)

    assert resp.status_code == 422
    data = resp.json()
    assert data["status"] == "failed"
    assert data["accepted"] == 0
    assert data["rejected"] == 1
    assert any(err["field"] == expected_field for err in data["errors"])


@pytest.mark.asyncio
async def test_duplicate_conversation_ids_rejected_within_batch() -> None:
    """Duplicate conversation IDs in one batch are rejected and reported."""
    batch = [
        _valid_conversation("DUP-001"),
        _valid_conversation("DUP-001"),
        _valid_conversation("DUP-002"),
    ]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/v1/conversations/batch", json=batch)

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "partial_success"
    assert data["total_received"] == 3
    assert data["accepted"] == 2
    assert data["rejected"] == 1
    assert [c["conversation_id"] for c in data["conversations"]] == [
        "DUP-001",
        "DUP-002",
    ]
    assert data["errors"][0]["conversation_id"] == "DUP-001"
    assert "Duplicate" in data["errors"][0]["error"]


@pytest.mark.asyncio
async def test_malformed_json_upload_returns_400() -> None:
    """Malformed JSON file returns HTTP 400 without crashing."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/conversations/upload",
            files={"file": ("broken.json", b"{not valid json", "application/json")},
        )

    assert resp.status_code == 400
    data = resp.json()
    assert data["status"] == "failed"
    assert "Malformed JSON" in data["errors"][0]["error"]


@pytest.mark.asyncio
async def test_invalid_csv_headers_returns_400() -> None:
    """CSV missing required headers returns HTTP 400 with missing column names."""
    bad_csv = b"conversation_id,role,content\nCSV-1,customer,Hello\n"
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/conversations/upload",
            files={"file": ("bad.csv", bad_csv, "text/csv")},
        )

    assert resp.status_code == 400
    data = resp.json()
    assert data["status"] == "failed"
    assert data["errors"][0]["field"] == "headers"
    assert "agent_id" in data["errors"][0]["error"]


@pytest.mark.asyncio
async def test_oversized_upload_returns_413() -> None:
    """Uploads exceeding configured max_upload_size_mb return HTTP 413."""
    small_limit_service = IngestionService(settings=Settings(max_upload_size_mb=1))
    app.dependency_overrides[get_ingestion_service] = lambda: small_limit_service

    oversized_bytes = b"x" * (1024 * 1024 + 10)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/conversations/upload",
            files={"file": ("huge.json", oversized_bytes, "application/json")},
        )

    assert resp.status_code == 413
    assert resp.json()["status"] == "failed"
    assert "exceeds maximum allowed upload size" in resp.json()["errors"][0]["error"]


@pytest.mark.asyncio
async def test_excessively_long_message_rejected() -> None:
    """Messages exceeding configured max_message_length are rejected."""
    strict_service = IngestionService(settings=Settings(max_message_length=100))
    app.dependency_overrides[get_ingestion_service] = lambda: strict_service

    payload = _valid_conversation("LONG-001")
    payload["messages"][0]["content"] = "A" * 101

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/v1/conversations", json=payload)

    assert resp.status_code == 422
    data = resp.json()
    assert data["errors"][0]["field"] == "messages[0].content"
    assert "100 chars" in data["errors"][0]["error"]


@pytest.mark.asyncio
async def test_partial_batch_success_reports_accepted_and_rejected() -> None:
    """A batch with valid and invalid conversations reports partial_success."""
    bad = _valid_conversation("BAD-1")
    bad["messages"] = []
    batch = [_valid_conversation("GOOD-1"), bad, _valid_conversation("GOOD-2")]

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/v1/conversations/batch", json=batch)

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "partial_success"
    assert data["total_received"] == 3
    assert data["accepted"] == 2
    assert data["rejected"] == 1
    assert len(data["conversations"]) == 2
    assert len(data["errors"]) == 1
    assert data["errors"][0]["conversation_id"] == "BAD-1"


@pytest.mark.asyncio
async def test_api_error_responses_unsupported_file_and_not_found() -> None:
    """Unsupported file types return 400 and missing conversation GET returns 404."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        bad_file = await client.post(
            "/api/v1/conversations/upload",
            files={"file": ("notes.txt", b"hello", "text/plain")},
        )
        assert bad_file.status_code == 400
        assert "Only .json and .csv files are accepted" in bad_file.json()["errors"][0]["error"]

        not_found = await client.get("/api/v1/conversations/DOES-NOT-EXIST")
        assert not_found.status_code == 404

        empty_batch = await client.post("/api/v1/conversations/batch", json=[])
        assert empty_batch.status_code == 400
