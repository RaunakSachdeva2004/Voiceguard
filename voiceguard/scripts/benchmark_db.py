"""Database persistence benchmark script for VoiceGuard Phase 6."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
import tracemalloc
import uuid

import psutil
from sqlalchemy import text

from src.benchmarking.benchmark import (
    compute_latency_stats,
    generate_benchmark_conversations,
)
from src.config import Settings
from src.database.connection import get_engine, get_session_factory, reset_engine
from src.services.evaluation_service import EvaluationService
from src.services.ingestion_service import IngestionService


def run_db_benchmark(count: int = 100, output_path: Path | None = None) -> dict[str, object]:
    """Measure PostgreSQL insertion, retrieval, batch ingestion, evaluation persistence, and memory."""
    settings = Settings(llm_enabled=False)
    reset_engine()
    engine = get_engine(settings)
    factory = get_session_factory(settings)

    # Ensure clean benchmark prefix
    run_id = uuid.uuid4().hex[:8]
    raw_records = generate_benchmark_conversations(count)
    for i, rec in enumerate(raw_records):
        rec["conversation_id"] = f"BENCH-{run_id}-{i:05d}"

    ingestion = IngestionService(settings=settings, session_factory=factory)
    evaluation = EvaluationService(
        settings=settings,
        ingestion_service=ingestion,
        session_factory=factory,
    )

    process = psutil.Process(os.getpid())
    rss_before_mb = process.memory_info().rss / (1024 * 1024)
    tracemalloc.start()

    # 1. Batch ingestion performance
    t_batch0 = time.perf_counter()
    batch_resp = ingestion.ingest_records(raw_records)
    batch_ingest_ms = (time.perf_counter() - t_batch0) * 1000.0
    assert batch_resp.accepted == count

    # 2. Single conversation insertion latency (10 samples)
    single_insert_latencies: list[float] = []
    single_samples = generate_benchmark_conversations(10)
    for i, rec in enumerate(single_samples):
        rec["conversation_id"] = f"BENCH-SINGLE-{run_id}-{i:03d}"
        t0 = time.perf_counter()
        resp = ingestion.ingest_single(rec)
        single_insert_latencies.append((time.perf_counter() - t0) * 1000.0)
        assert resp.accepted == 1

    # 3. Single conversation retrieval latency
    retrieval_latencies: list[float] = []
    for i in range(count):
        cid = f"BENCH-{run_id}-{i:05d}"
        t0 = time.perf_counter()
        conv = ingestion.get_conversation(cid)
        retrieval_latencies.append((time.perf_counter() - t0) * 1000.0)
        assert conv is not None

    # 4. Evaluation persistence overhead
    eval_persist_latencies: list[float] = []
    eval_ids: list[str] = []
    for i in range(min(count, 50)):
        cid = f"BENCH-{run_id}-{i:05d}"
        t0 = time.perf_counter()
        res = evaluation.evaluate_conversation(cid)
        eval_persist_latencies.append((time.perf_counter() - t0) * 1000.0)
        eval_ids.append(res.evaluation_id)

    # 5. Historical paginated query performance
    history_latencies: list[float] = []
    for page in range(1, 6):
        t0 = time.perf_counter()
        items, total = ingestion.list_conversations(page=page, page_size=20)
        history_latencies.append((time.perf_counter() - t0) * 1000.0)
        assert total >= count

    eval_history_latencies: list[float] = []
    for eid in eval_ids[:20]:
        t0 = time.perf_counter()
        ev = evaluation.get_evaluation(eid)
        eval_history_latencies.append((time.perf_counter() - t0) * 1000.0)
        assert ev is not None

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_after_mb = process.memory_info().rss / (1024 * 1024)

    # Clean up benchmark rows so dev DB stays tidy
    with engine.begin() as conn:
        conn.execute(
            text("DELETE FROM conversations WHERE conversation_id LIKE :prefix"),
            {"prefix": f"BENCH-%{run_id}%"},
        )

    results = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "count": count,
        "batch_ingestion": {
            "total_ms": round(batch_ingest_ms, 3),
            "throughput_conv_per_sec": round(count / (batch_ingest_ms / 1000.0), 2),
        },
        "single_insertion_latency": compute_latency_stats(single_insert_latencies),
        "retrieval_latency": compute_latency_stats(retrieval_latencies),
        "evaluation_with_persistence_latency": compute_latency_stats(eval_persist_latencies),
        "historical_paginated_list_latency": compute_latency_stats(history_latencies),
        "evaluation_lookup_latency": compute_latency_stats(eval_history_latencies),
        "memory": {
            "rss_before_mb": round(rss_before_mb, 2),
            "rss_after_mb": round(rss_after_mb, 2),
            "rss_delta_mb": round(rss_after_mb - rss_before_mb, 2),
            "peak_traced_mb": round(peak_bytes / (1024 * 1024), 2),
        },
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run VoiceGuard PostgreSQL benchmarks.")
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--output", type=str, default="reports/db_benchmark_results.json")
    args = parser.parse_args()
    out = run_db_benchmark(count=args.count, output_path=Path(args.output))
    print(json.dumps(out, indent=2))
