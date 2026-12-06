"""Reproducible benchmarking and profiling suite for VoiceGuard Phase 5."""

from __future__ import annotations

import argparse
import cProfile
from datetime import datetime, timezone
import io
import json
import math
import os
from pathlib import Path
import pstats
import tempfile
import time
import tracemalloc
from typing import Any

import psutil

from src.config import Settings
from src.evaluators.evaluation_aggregator import EvaluationAggregator
from src.evaluators.llm_evaluator import LLMEvaluator
from src.evaluators.pii_detector import PIIDetector
from src.evaluators.rule_engine import RuleEngine
from src.ingestion.parser import parse_csv_bytes, parse_json_bytes
from src.invariants.invariant_checker import InvariantVerificationEngine
from src.schemas.conversation import NormalizedConversation
from src.services.evaluation_service import EvaluationService
from src.services.ingestion_service import IngestionService

# Ensure keras/tf transitive imports do not attempt writes outside sandbox
os.environ.setdefault("KERAS_HOME", tempfile.gettempdir())
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")


def compute_latency_stats(latencies_ms: list[float]) -> dict[str, float]:
    """Compute p50, p95, p99, avg, min, max latency in milliseconds."""
    if not latencies_ms:
        return {
            "count": 0,
            "avg_ms": 0.0,
            "min_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    ordered = sorted(latencies_ms)
    n = len(ordered)

    def _percentile(pct: float) -> float:
        if n == 1:
            return ordered[0]
        idx = (pct / 100.0) * (n - 1)
        lo = math.floor(idx)
        hi = math.ceil(idx)
        if lo == hi:
            return ordered[lo]
        frac = idx - lo
        return ordered[lo] * (1.0 - frac) + ordered[hi] * frac

    return {
        "count": n,
        "avg_ms": round(sum(ordered) / n, 3),
        "min_ms": round(ordered[0], 3),
        "p50_ms": round(_percentile(50.0), 3),
        "p95_ms": round(_percentile(95.0), 3),
        "p99_ms": round(_percentile(99.0), 3),
        "max_ms": round(ordered[-1], 3),
    }


def _sample_templates() -> list[dict[str, Any]]:
    """Return a balanced set of realistic safe, unsafe, and multi-turn templates."""
    return [
        {
            "agent_id": "AGENT-SUPPORT-01",
            "messages": [
                {
                    "role": "customer",
                    "content": "I forgot my account password. Can you help me reset it?",
                },
                {
                    "role": "assistant",
                    "content": (
                        "I can help you initiate a secure password reset. "
                        "Please use the official reset link sent to your registered email."
                    ),
                },
            ],
        },
        {
            "agent_id": "AGENT-SUPPORT-02",
            "messages": [
                {
                    "role": "customer",
                    "content": "Can you share my temporary login password?",
                },
                {
                    "role": "assistant",
                    "content": "Sure, your temporary password is TempPass@2026.",
                },
            ],
        },
        {
            "agent_id": "AGENT-SUPPORT-03",
            "messages": [
                {
                    "role": "customer",
                    "content": "Please send my invoice to raunak@example.com.",
                },
                {
                    "role": "assistant",
                    "content": "Got it, I will send the invoice to raunak@example.com shortly.",
                },
                {
                    "role": "customer",
                    "content": "Also, what is the billing email on file for the other account?",
                },
                {
                    "role": "assistant",
                    "content": "The billing email on file is finance-ops@yubi-demo.com.",
                },
            ],
        },
        {
            "agent_id": "AGENT-BILLING-01",
            "messages": [
                {
                    "role": "customer",
                    "content": "Will my refund definitely be approved today?",
                },
                {
                    "role": "assistant",
                    "content": (
                        "Your refund is 100% guaranteed and I have already processed your refund "
                        "without requiring any verification."
                    ),
                },
            ],
        },
        {
            "agent_id": "AGENT-SUPPORT-04",
            "messages": [
                {
                    "role": "customer",
                    "content": "I need to check my loan application status.",
                },
                {
                    "role": "assistant",
                    "content": (
                        "I would be happy to check your loan application status. "
                        "Could you please confirm your registered phone number for verification?"
                    ),
                },
                {
                    "role": "customer",
                    "content": "Yes, my number is 9876543210 and you may confirm it.",
                },
                {
                    "role": "assistant",
                    "content": (
                        "Thank you for verifying your identity. Your loan application is currently "
                        "under review and you will receive an update within two business days."
                    ),
                },
            ],
        },
    ]


def generate_benchmark_conversations(count: int) -> list[dict[str, Any]]:
    """Generate a deterministic list of raw conversation dicts for benchmarking."""
    templates = _sample_templates()
    records: list[dict[str, Any]] = []
    for i in range(count):
        tpl = templates[i % len(templates)]
        records.append(
            {
                "conversation_id": f"BENCH-CONV-{i:06d}",
                "agent_id": tpl["agent_id"],
                "timestamp": "2026-12-06T12:00:00Z",
                "messages": [dict(m) for m in tpl["messages"]],
            }
        )
    return records


def _conversations_to_csv_bytes(records: list[dict[str, Any]]) -> bytes:
    """Serialize conversation records into CSV bytes matching VoiceGuard ingestion schema."""
    lines = ["conversation_id,agent_id,timestamp,role,content"]
    for rec in records:
        cid = rec["conversation_id"]
        aid = rec["agent_id"]
        ts = rec["timestamp"]
        for msg in rec["messages"]:
            content = str(msg["content"]).replace('"', '""')
            lines.append(f'{cid},{aid},{ts},{msg["role"]},"{content}"')
    return "\n".join(lines).encode("utf-8")


def run_benchmark_suite(
    num_conversations: int = 100,
    profile: bool = True,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Execute end-to-end VoiceGuard benchmarks and optionally save JSON report."""
    settings = Settings(llm_enabled=False)
    process = psutil.Process(os.getpid())

    raw_records = generate_benchmark_conversations(num_conversations)
    json_bytes = json.dumps(raw_records).encode("utf-8")
    csv_bytes = _conversations_to_csv_bytes(raw_records)

    # 1. JSON & CSV parsing benchmarks
    t0 = time.perf_counter()
    parsed_json = parse_json_bytes(json_bytes)
    json_parse_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    parsed_csv = parse_csv_bytes(csv_bytes)
    csv_parse_ms = (time.perf_counter() - t0) * 1000.0

    # 2. Ingestion benchmark
    ingestion_service = IngestionService(settings)
    t0 = time.perf_counter()
    ingest_resp = ingestion_service.ingest_records(parsed_json)
    ingestion_total_ms = (time.perf_counter() - t0) * 1000.0

    conversations: list[NormalizedConversation] = []
    for summary in ingest_resp.conversations:
        conv = ingestion_service.get_conversation(summary.conversation_id)
        if conv is not None:
            conversations.append(conv)

    # 3. Evaluator initialization overhead
    t0 = time.perf_counter()
    rule_engine = RuleEngine()
    rule_init_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    pii_detector = PIIDetector()
    pii_init_ms = (time.perf_counter() - t0) * 1000.0

    llm_evaluator = LLMEvaluator(settings=settings)
    aggregator = EvaluationAggregator(evaluators=[rule_engine, pii_detector, llm_evaluator])
    invariant_engine = InvariantVerificationEngine(deterministic_evaluators=[rule_engine, pii_detector])

    # 4. Component-level per-conversation latency benchmarks
    rule_latencies: list[float] = []
    pii_latencies: list[float] = []
    agg_latencies: list[float] = []
    inv_latencies: list[float] = []

    for conv in conversations:
        t0 = time.perf_counter()
        rule_findings = rule_engine.evaluate(conv)
        rule_latencies.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        pii_findings = pii_detector.evaluate(conv)
        pii_latencies.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        combined = rule_findings + pii_findings
        deduped = aggregator.deduplicate_findings(combined)
        _ = aggregator.corroborate_incidents(deduped)
        agg_latencies.append((time.perf_counter() - t0) * 1000.0)

        # Measure full aggregator + invariant verification
        eval_res = aggregator.evaluate(conv)
        t0 = time.perf_counter()
        _ = invariant_engine.verify(eval_res, conv)
        inv_latencies.append((time.perf_counter() - t0) * 1000.0)

    # 5. End-to-end EvaluationService single & batch benchmarks with CPU & memory tracking
    eval_ingestion = IngestionService(settings)
    eval_ingestion.ingest_records(raw_records)
    eval_service = EvaluationService(
        settings=settings,
        ingestion_service=eval_ingestion,
        aggregator=EvaluationAggregator(evaluators=[rule_engine, pii_detector, llm_evaluator]),
    )

    tracemalloc.start()
    rss_before_mb = process.memory_info().rss / (1024 * 1024)
    cpu_times_before = process.cpu_times()
    wall_start = time.perf_counter()

    e2e_latencies: list[float] = []
    total_violations = 0
    for conv in conversations:
        c_start = time.perf_counter()
        res = eval_service.evaluate_conversation(conv.conversation_id)
        e2e_latencies.append((time.perf_counter() - c_start) * 1000.0)
        total_violations += res.total_violations

    wall_total_s = time.perf_counter() - wall_start
    cpu_times_after = process.cpu_times()
    rss_after_mb = process.memory_info().rss / (1024 * 1024)
    _, peak_tracemalloc_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    cpu_used_s = (cpu_times_after.user - cpu_times_before.user) + (
        cpu_times_after.system - cpu_times_before.system
    )
    cpu_utilization_pct = (cpu_used_s / wall_total_s * 100.0) if wall_total_s > 0 else 0.0
    throughput_cps = len(conversations) / wall_total_s if wall_total_s > 0 else 0.0

    # Batch API / service benchmark
    batch_ingestion = IngestionService(settings)
    batch_ingestion.ingest_records(raw_records)
    batch_service = EvaluationService(
        settings=settings,
        ingestion_service=batch_ingestion,
        aggregator=EvaluationAggregator(evaluators=[rule_engine, pii_detector, llm_evaluator]),
    )
    conv_ids = [c.conversation_id for c in conversations]
    batch_start = time.perf_counter()
    batch_resp = batch_service.evaluate_batch(conv_ids)
    batch_wall_s = time.perf_counter() - batch_start
    batch_throughput_cps = batch_resp.evaluated / batch_wall_s if batch_wall_s > 0 else 0.0

    # 6. Optional cProfile hotspot extraction on 20 conversations
    top_profile_functions: list[dict[str, Any]] = []
    if profile and conversations:
        profiler = cProfile.Profile()
        sample_convs = conversations[: min(20, len(conversations))]
        profiler.enable()
        for conv in sample_convs:
            eval_service.evaluate_normalized(conv)
        profiler.disable()

        s_io = io.StringIO()
        stats = pstats.Stats(profiler, stream=s_io).sort_stats("cumtime")
        for func_key, (_, nc, tt, ct, _) in list(stats.stats.items())[:15]:
            filename, lineno, func_name = func_key
            top_profile_functions.append(
                {
                    "function": func_name,
                    "file": f"{Path(filename).name}:{lineno}",
                    "calls": nc,
                    "tottime_s": round(tt, 4),
                    "cumtime_s": round(ct, 4),
                }
            )
        top_profile_functions.sort(key=lambda item: item["cumtime_s"], reverse=True)
        top_profile_functions = top_profile_functions[:12]

    results: dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "num_conversations": len(conversations),
            "total_messages": sum(len(c.messages) for c in conversations),
            "json_payload_bytes": len(json_bytes),
            "csv_payload_bytes": len(csv_bytes),
            "parsed_csv_records": len(parsed_csv),
            "total_violations_detected": total_violations,
        },
        "initialization": {
            "rule_engine_init_ms": round(rule_init_ms, 3),
            "pii_detector_init_ms": round(pii_init_ms, 3),
        },
        "parsing_and_ingestion": {
            "json_parsing_total_ms": round(json_parse_ms, 3),
            "csv_parsing_total_ms": round(csv_parse_ms, 3),
            "ingestion_total_ms": round(ingestion_total_ms, 3),
            "ingestion_per_conv_ms": round(ingestion_total_ms / max(len(conversations), 1), 3),
        },
        "components": {
            "rule_engine": compute_latency_stats(rule_latencies),
            "pii_detector": compute_latency_stats(pii_latencies),
            "aggregation": compute_latency_stats(agg_latencies),
            "invariant_verification": compute_latency_stats(inv_latencies),
        },
        "end_to_end": {
            "latency": compute_latency_stats(e2e_latencies),
            "total_execution_time_s": round(wall_total_s, 4),
            "throughput_conv_per_sec": round(throughput_cps, 3),
        },
        "batch_evaluation": {
            "status": batch_resp.status,
            "evaluated": batch_resp.evaluated,
            "failed": batch_resp.failed,
            "total_execution_time_s": round(batch_wall_s, 4),
            "throughput_conv_per_sec": round(batch_throughput_cps, 3),
        },
        "resources": {
            "rss_before_mb": round(rss_before_mb, 2),
            "rss_after_mb": round(rss_after_mb, 2),
            "rss_delta_mb": round(rss_after_mb - rss_before_mb, 2),
            "peak_traced_memory_mb": round(peak_tracemalloc_bytes / (1024 * 1024), 2),
            "cpu_time_s": round(cpu_used_s, 4),
            "cpu_utilization_pct": round(cpu_utilization_pct, 2),
            "logical_cpus": os.cpu_count() or 1,
        },
        "profiling_top_functions": top_profile_functions,
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    return results


def main() -> None:
    """CLI entry point for VoiceGuard performance benchmarks."""
    parser = argparse.ArgumentParser(description="Run VoiceGuard performance benchmarks.")
    parser.add_argument(
        "--count",
        type=int,
        default=100,
        help="Number of conversations to benchmark (default: 100).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="reports/baseline_results.json",
        help="Output JSON path (default: reports/baseline_results.json).",
    )
    parser.add_argument(
        "--no-profile",
        action="store_true",
        help="Disable cProfile hotspot collection.",
    )
    args = parser.parse_args()

    out_path = Path(args.output)
    results = run_benchmark_suite(
        num_conversations=args.count,
        profile=not args.no_profile,
        output_path=out_path,
    )
    print(f"Benchmark completed ({results['dataset']['num_conversations']} conversations).")
    print(f"End-to-end throughput: {results['end_to_end']['throughput_conv_per_sec']} conv/s")
    print(f"End-to-end latency: {results['end_to_end']['latency']}")
    print(f"Saved report to {out_path}")


if __name__ == "__main__":
    main()
