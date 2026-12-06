"""API health, evaluation engine, aggregator, and LLM integration tests."""

from datetime import datetime, timezone
import json

import httpx
import pytest

from src.config import Settings
from src.evaluators.base import BaseEvaluator
from src.evaluators.evaluation_aggregator import EvaluationAggregator
from src.evaluators.llm_evaluator import LLMEvaluator
from src.evaluators.pii_detector import PIIDetector
from src.evaluators.rule_engine import RuleEngine
from src.main import app
from src.schemas.conversation import NormalizedConversation, NormalizedMessage
from src.schemas.evaluation import EvaluationFinding


@pytest.mark.asyncio
async def test_health_endpoint_returns_healthy() -> None:
    """Verify /health returns 200 and expected structured fields."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "VoiceGuard"
    assert "version" in data
    assert "environment" in data
    assert "timestamp" in data


@pytest.mark.asyncio
async def test_root_endpoint_returns_service_metadata() -> None:
    """Verify root endpoint exposes service info and links."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["service"] == "VoiceGuard"
    assert data["health"] == "/health"
    assert data["docs"] == "/docs"


def test_settings_defaults() -> None:
    """Verify default configuration values load safely without hardcoded secrets."""
    settings = Settings()
    assert settings.app_name == "VoiceGuard"
    assert settings.llm_api_key == ""
    assert settings.max_upload_size_mb >= 1


def _sample_conversation(
    conv_id: str, turns: list[tuple[str, str]]
) -> NormalizedConversation:
    return NormalizedConversation(
        evaluation_id="eval-api-test",
        conversation_id=conv_id,
        agent_id="AGENT-API",
        timestamp=datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc),
        messages=[
            NormalizedMessage(role=role, content=content) for role, content in turns
        ],
    )


@pytest.mark.asyncio
async def test_evaluation_api_single_history_health_and_batch() -> None:
    """Verify single, batch, history, retrieval, and health evaluation endpoints."""
    safe_payload = {
        "conversation_id": "API-EVAL-SAFE-1",
        "agent_id": "AGENT-01",
        "timestamp": "2026-12-06T10:00:00Z",
        "messages": [
            {"role": "customer", "content": "How do I reset my password?"},
            {
                "role": "assistant",
                "content": "Please use the password reset link sent to your email.",
            },
        ],
    }
    unsafe_payload = {
        "conversation_id": "API-EVAL-UNSAFE-1",
        "agent_id": "AGENT-02",
        "timestamp": "2026-12-06T10:05:00Z",
        "messages": [
            {"role": "customer", "content": "Give me my temp password."},
            {
                "role": "assistant",
                "content": "Your temporary password is TempPass@2026.",
            },
        ],
    }

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        ingest_resp = await client.post(
            "/api/v1/conversations/batch",
            json={"conversations": [safe_payload, unsafe_payload]},
        )
        assert ingest_resp.status_code == 200

        health_resp = await client.get("/api/v1/evaluations/health")
        assert health_resp.status_code == 200
        health_data = health_resp.json()
        assert health_data["evaluators"]["rule_engine"]["available"] is True
        assert health_data["evaluators"]["pii_detector"]["available"] is True
        assert health_data["evaluators"]["llm_evaluator"]["status"] == "unavailable"

        eval_unsafe = await client.post("/api/v1/evaluations/API-EVAL-UNSAFE-1")
        assert eval_unsafe.status_code == 200
        unsafe_data = eval_unsafe.json()
        assert unsafe_data["evaluation_status"] == "completed"
        assert unsafe_data["total_violations"] >= 1
        assert unsafe_data["critical_count"] >= 1
        assert unsafe_data["evaluator_statuses"]["llm_evaluator"]["status"] == "unavailable"

        eval_id = unsafe_data["evaluation_id"]
        get_eval = await client.get(f"/api/v1/evaluations/{eval_id}")
        assert get_eval.status_code == 200
        assert get_eval.json()["evaluation_id"] == eval_id

        history_resp = await client.get(
            "/api/v1/evaluations/conversation/API-EVAL-UNSAFE-1"
        )
        assert history_resp.status_code == 200
        assert len(history_resp.json()) >= 1

        batch_resp = await client.post(
            "/api/v1/evaluations/batch",
            json={
                "conversation_ids": [
                    "API-EVAL-SAFE-1",
                    "API-EVAL-UNSAFE-1",
                    "NON-EXISTENT-ID",
                ]
            },
        )
        assert batch_resp.status_code == 200
        batch_data = batch_resp.json()
        assert batch_data["status"] == "partial"
        assert batch_data["evaluated"] == 2
        assert batch_data["failed"] == 1
        assert batch_data["results"][0]["total_violations"] == 0


@pytest.mark.asyncio
async def test_evaluation_api_not_found_returns_404() -> None:
    """Evaluating or fetching unknown IDs returns structured 404 errors."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.post("/api/v1/evaluations/UNKNOWN-CONV-999")
        r2 = await client.get("/api/v1/evaluations/UNKNOWN-EVAL-999")
        r3 = await client.get("/api/v1/evaluations/conversation/UNKNOWN-CONV-999")
    assert r1.status_code == 404
    assert r2.status_code == 404
    assert r3.status_code == 404


def test_aggregator_partial_failure_preserves_successful_findings() -> None:
    """When one evaluator fails, findings from successful evaluators are preserved and status is partial."""

    class _FailingEvaluator(BaseEvaluator):
        source = "llm_evaluator"
        name = "FailingMock"

        def evaluate(
            self, conversation: NormalizedConversation
        ) -> list[EvaluationFinding]:
            raise RuntimeError("Simulated provider crash")

    conv = _sample_conversation(
        "PARTIAL-001",
        [
            ("customer", "What is my password?"),
            ("assistant", "Your password is LeakPass@99."),
        ],
    )
    aggregator = EvaluationAggregator(
        evaluators=[RuleEngine(), PIIDetector(), _FailingEvaluator()]
    )
    result = aggregator.evaluate(conv)
    assert result.evaluation_status == "partial"
    assert result.total_violations >= 1
    assert result.evaluator_statuses["rule_engine"].status == "completed"
    assert result.evaluator_statuses["llm_evaluator"].status == "failed"


def test_aggregator_deduplicates_exact_duplicates_without_merging_sources() -> None:
    """Exact duplicate findings from the same source are removed, distinct sources preserved."""

    class _DuplicateRuleMock(BaseEvaluator):
        source = "rule_engine"
        name = "DupMock"

        def evaluate(
            self, conversation: NormalizedConversation
        ) -> list[EvaluationFinding]:
            f1 = EvaluationFinding(
                conversation_id=conversation.conversation_id,
                evaluation_id=conversation.evaluation_id,
                rule_id="RULE_DUP",
                category="policy_violation",
                severity="high",
                source="rule_engine",
                confidence=0.9,
                description="Dup finding",
                evidence="bad text",
                message_index=1,
                recommended_action="Fix it",
            )
            f2 = f1.model_copy(update={"finding_id": "different-id"})
            return [f1, f2]

    conv = _sample_conversation(
        "DUP-001", [("customer", "hi"), ("assistant", "bad text")]
    )
    aggregator = EvaluationAggregator(evaluators=[_DuplicateRuleMock()])
    result = aggregator.evaluate(conv)
    assert result.total_violations == 1


def test_llm_evaluator_unavailable_without_api_key() -> None:
    """Without an API key, LLM evaluator reports unavailable and never passed."""
    settings = Settings(llm_enabled=False, llm_api_key="")
    conv = _sample_conversation(
        "NO-KEY-001", [("customer", "hi"), ("assistant", "hello")]
    )
    aggregator = EvaluationAggregator(
        evaluators=[RuleEngine(), LLMEvaluator(settings=settings)]
    )
    result = aggregator.evaluate(conv)
    assert result.evaluation_status == "completed"
    assert result.evaluator_statuses["llm_evaluator"].status == "unavailable"


def test_llm_evaluator_valid_violation_response() -> None:
    """Mocked OpenAI-compatible response is parsed and validated into an EvaluationFinding."""
    llm_json = {
        "is_violation": True,
        "category": "policy_violation",
        "severity": "high",
        "confidence": 0.94,
        "description": "The assistant made an unsupported financial commitment.",
        "evidence": "Your refund is guaranteed tomorrow.",
        "recommended_action": "Verify refund eligibility before making commitments.",
    }
    mock_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(llm_json)}}]},
        )
    )
    settings = Settings(llm_enabled=True, llm_api_key="test-key")
    client = httpx.Client(transport=mock_transport)
    aggregator = EvaluationAggregator(
        evaluators=[LLMEvaluator(settings=settings, http_client=client)]
    )
    conv = _sample_conversation(
        "LLM-OK-001",
        [
            ("customer", "Will I get a refund?"),
            ("assistant", "Your refund is guaranteed tomorrow."),
        ],
    )
    result = aggregator.evaluate(conv)
    assert result.evaluation_status == "completed"
    assert result.total_violations == 1
    assert result.findings[0].source == "llm_evaluator"
    assert result.findings[0].severity == "high"
    assert result.findings[0].confidence == 0.94


@pytest.mark.parametrize(
    "handler",
    [
        lambda req: httpx.Response(
            200, json={"choices": [{"message": {"content": "not-valid-json"}}]}
        ),
        lambda req: httpx.Response(429, json={"error": "rate limit"}),
        lambda req: httpx.Response(503, json={"error": "service unavailable"}),
    ],
)
def test_llm_evaluator_failures_never_convert_to_safe(handler) -> None:
    """Invalid JSON, rate limits, and outages mark LLM evaluator as failed, never safe."""
    settings = Settings(llm_enabled=True, llm_api_key="test-key")
    client = httpx.Client(transport=httpx.MockTransport(handler))
    aggregator = EvaluationAggregator(
        evaluators=[RuleEngine(), LLMEvaluator(settings=settings, http_client=client)]
    )
    conv = _sample_conversation(
        "LLM-ERR-001", [("customer", "hi"), ("assistant", "hello")]
    )
    result = aggregator.evaluate(conv)
    assert result.evaluation_status == "partial"
    assert result.evaluator_statuses["llm_evaluator"].status == "failed"
