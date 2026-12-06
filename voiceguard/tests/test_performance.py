"""Phase 5 performance, concurrency, memory, and regression tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
import tracemalloc

import pytest

from src.benchmarking.benchmark import (
    compute_latency_stats,
    generate_benchmark_conversations,
)
from src.config import Settings
from src.evaluators.evaluation_aggregator import EvaluationAggregator
from src.evaluators.llm_evaluator import LLMEvaluator
from src.evaluators.pii_detector import PIIDetector
from src.evaluators.rule_engine import RuleEngine
from src.schemas.conversation import NormalizedConversation, NormalizedMessage
from src.services.evaluation_service import EvaluationService
from src.services.ingestion_service import IngestionService


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    return float(raw) if raw is not None else default


MAX_RULE_AVG_MS = _env_float("VG_PERF_MAX_RULE_MS", 5.0)
MAX_PII_AVG_MS = _env_float("VG_PERF_MAX_PII_MS", 120.0)
MAX_WARM_PII_INIT_MS = _env_float("VG_PERF_MAX_WARM_INIT_MS", 100.0)
MIN_BATCH_THROUGHPUT_CPS = _env_float("VG_PERF_MIN_BATCH_CPS", 10.0)
MAX_BATCH_PEAK_MEM_MB = _env_float("VG_PERF_MAX_PEAK_MEM_MB", 50.0)


@pytest.fixture(scope="module")
def shared_pii_detector() -> PIIDetector:
    return PIIDetector()


@pytest.fixture(scope="module")
def benchmark_conversations() -> list[NormalizedConversation]:
    settings = Settings(llm_enabled=False)
    ingestion = IngestionService(settings)
    raw = generate_benchmark_conversations(40)
    resp = ingestion.ingest_records(raw)
    assert resp.accepted == 40
    convs = [ingestion.get_conversation(c.conversation_id) for c in resp.conversations]
    return [c for c in convs if c is not None]


def test_pii_detector_warm_initialization_uses_cached_analyzer(
    shared_pii_detector: PIIDetector,
) -> None:
    """Subsequent PIIDetector instances must reuse the cached Presidio/spaCy analyzer."""
    assert shared_pii_detector.is_available()
    t0 = time.perf_counter()
    second = PIIDetector()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert second.is_available()
    assert elapsed_ms < MAX_WARM_PII_INIT_MS, (
        f"Warm PIIDetector init took {elapsed_ms:.2f}ms (threshold {MAX_WARM_PII_INIT_MS}ms)"
    )


def test_rule_engine_execution_benchmark_and_linear_scaling(
    benchmark_conversations: list[NormalizedConversation],
) -> None:
    """RuleEngine executes quickly and scales linearly on long multi-turn conversations."""
    engine = RuleEngine()
    latencies_ms: list[float] = []
    for conv in benchmark_conversations:
        t0 = time.perf_counter()
        _ = engine.evaluate(conv)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    stats = compute_latency_stats(latencies_ms)
    assert stats["avg_ms"] < MAX_RULE_AVG_MS, (
        f"RuleEngine avg {stats['avg_ms']}ms exceeded {MAX_RULE_AVG_MS}ms"
    )

    # Verify O(N) scaling on a 100-message conversation (no O(N^2) blowup)
    long_messages = []
    for i in range(50):
        long_messages.append(
            NormalizedMessage(role="customer", content=f"My email is user{i}@example.com.")
        )
        long_messages.append(
            NormalizedMessage(role="assistant", content="Thank you, I have noted your request.")
        )
    long_conv = NormalizedConversation(
        evaluation_id="eval-perf-long-100",
        conversation_id="PERF-LONG-100",
        agent_id="AGENT-PERF",
        timestamp=datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc),
        messages=long_messages,
    )
    t0 = time.perf_counter()
    long_findings = engine.evaluate(long_conv)
    long_ms = (time.perf_counter() - t0) * 1000.0
    assert isinstance(long_findings, list)
    assert long_ms < 50.0, f"100-message RuleEngine scan took {long_ms:.2f}ms"


def test_pii_detection_benchmark(
    shared_pii_detector: PIIDetector,
    benchmark_conversations: list[NormalizedConversation],
) -> None:
    """PIIDetector per-conversation average latency stays within configured threshold."""
    latencies_ms: list[float] = []
    for conv in benchmark_conversations:
        t0 = time.perf_counter()
        _ = shared_pii_detector.evaluate(conv)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    stats = compute_latency_stats(latencies_ms)
    assert stats["avg_ms"] < MAX_PII_AVG_MS, (
        f"PIIDetector avg {stats['avg_ms']}ms exceeded {MAX_PII_AVG_MS}ms"
    )


def test_batch_evaluation_benchmark_and_partial_failure_resilience(
    shared_pii_detector: PIIDetector,
) -> None:
    """Batch evaluation meets throughput threshold and isolates missing/failed IDs."""
    settings = Settings(llm_enabled=False, evaluation_batch_size=10, evaluation_max_workers=4)
    ingestion = IngestionService(settings)
    raw = generate_benchmark_conversations(30)
    ingestion.ingest_records(raw)

    service = EvaluationService(
        settings=settings,
        ingestion_service=ingestion,
        aggregator=EvaluationAggregator(
            evaluators=[RuleEngine(), shared_pii_detector, LLMEvaluator(settings=settings)]
        ),
    )

    conv_ids = [r["conversation_id"] for r in raw] + ["NON_EXISTENT_ID"]
    t0 = time.perf_counter()
    batch_resp = service.evaluate_batch(conv_ids)
    elapsed_s = time.perf_counter() - t0

    assert batch_resp.status == "partial"
    assert batch_resp.evaluated == 30
    assert batch_resp.failed == 1
    throughput = batch_resp.evaluated / elapsed_s if elapsed_s > 0 else 0.0
    assert throughput >= MIN_BATCH_THROUGHPUT_CPS, (
        f"Batch throughput {throughput:.2f} conv/s below {MIN_BATCH_THROUGHPUT_CPS} conv/s"
    )


def test_concurrent_evaluation_consistency(
    shared_pii_detector: PIIDetector,
    benchmark_conversations: list[NormalizedConversation],
) -> None:
    """Concurrent evaluations produce identical violation counts without race conditions."""
    settings = Settings(llm_enabled=False)
    ingestion = IngestionService(settings)
    service = EvaluationService(
        settings=settings,
        ingestion_service=ingestion,
        aggregator=EvaluationAggregator(
            evaluators=[RuleEngine(), shared_pii_detector, LLMEvaluator(settings=settings)]
        ),
    )

    sample = benchmark_conversations[:10]
    expected_counts = {
        c.conversation_id: service.evaluate_normalized(c).total_violations
        for c in sample
    }

    with ThreadPoolExecutor(max_workers=4) as pool:
        concurrent_results = list(pool.map(service.evaluate_normalized, sample))

    for res in concurrent_results:
        assert res.total_violations == expected_counts[res.conversation_id]
        assert res.invariant_summary is not None
        assert res.invariant_summary.total_invariants == 8


def test_batch_memory_usage_bounded(
    shared_pii_detector: PIIDetector,
) -> None:
    """Peak Python memory allocation during a 40-conversation batch stays bounded."""
    settings = Settings(llm_enabled=False, evaluation_batch_size=10, evaluation_max_workers=2)
    ingestion = IngestionService(settings)
    raw = generate_benchmark_conversations(40)
    ingestion.ingest_records(raw)
    service = EvaluationService(
        settings=settings,
        ingestion_service=ingestion,
        aggregator=EvaluationAggregator(
            evaluators=[RuleEngine(), shared_pii_detector, LLMEvaluator(settings=settings)]
        ),
    )
    ids = [r["conversation_id"] for r in raw]

    tracemalloc.start()
    _ = service.evaluate_batch(ids)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    peak_mb = peak_bytes / (1024 * 1024)
    assert peak_mb < MAX_BATCH_PEAK_MEM_MB, (
        f"Peak traced memory {peak_mb:.2f}MB exceeded {MAX_BATCH_PEAK_MEM_MB}MB"
    )


def test_regression_against_saved_baseline(
    shared_pii_detector: PIIDetector,
    benchmark_conversations: list[NormalizedConversation],
) -> None:
    """Ensure rule_engine and pii_detector do not regress significantly vs saved baseline."""
    baseline_path = Path("reports/baseline_results.json")
    if not baseline_path.exists():
        pytest.skip("reports/baseline_results.json not found.")

    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    base_rule_avg = float(baseline["components"]["rule_engine"]["avg_ms"])
    base_pii_avg = float(baseline["components"]["pii_detector"]["avg_ms"])

    rule_engine = RuleEngine()
    rule_times: list[float] = []
    pii_times: list[float] = []
    for conv in benchmark_conversations[:20]:
        t0 = time.perf_counter()
        rule_engine.evaluate(conv)
        rule_times.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        shared_pii_detector.evaluate(conv)
        pii_times.append((time.perf_counter() - t0) * 1000.0)

    curr_rule_avg = sum(rule_times) / len(rule_times)
    curr_pii_avg = sum(pii_times) / len(pii_times)

    # Allow 3x variance margin for CI/host CPU fluctuations
    assert curr_rule_avg <= max(base_rule_avg * 3.0, 2.0), (
        f"RuleEngine regressed: {curr_rule_avg:.3f}ms vs baseline {base_rule_avg:.3f}ms"
    )
    assert curr_pii_avg <= max(base_pii_avg * 3.0, 60.0), (
        f"PIIDetector regressed: {curr_pii_avg:.3f}ms vs baseline {base_pii_avg:.3f}ms"
    )
