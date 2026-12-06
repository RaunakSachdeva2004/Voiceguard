"""Reproducible load-testing suite for VoiceGuard API and batch evaluation."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
from typing import Any

import httpx
import psutil

from src.api.routes import evaluations as eval_routes
from src.benchmarking.benchmark import (
    compute_latency_stats,
    generate_benchmark_conversations,
)
from src.main import create_app

os.environ.setdefault("KERAS_HOME", tempfile.gettempdir())
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")


def _install_sandbox_safe_event_loop_policy() -> None:
    """Use IOCP self-wakeup on Windows to avoid socketpair() blocks in sandboxes."""
    if sys.platform != "win32":
        return
    import _overlapped

    class _IocpProactorEventLoop(asyncio.ProactorEventLoop):
        def _make_self_pipe(self) -> None:
            self._ssock = None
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
        def new_event_loop(self) -> asyncio.AbstractEventLoop:
            return _IocpProactorEventLoop()

    asyncio.set_event_loop_policy(_IocpEventLoopPolicy())


async def _ingest_workload(
    client: httpx.AsyncClient,
    records: list[dict[str, Any]],
    chunk_size: int = 500,
) -> list[str]:
    """Ingest benchmark conversations via POST /api/v1/conversations/upload."""
    conv_ids: list[str] = []
    for start in range(0, len(records), chunk_size):
        chunk = records[start : start + chunk_size]
        payload_bytes = json.dumps(chunk).encode("utf-8")
        resp = await client.post(
            "/api/v1/conversations/upload",
            files={"file": (f"load_{start}.json", payload_bytes, "application/json")},
            timeout=60.0,
        )
        if resp.status_code != 200:
            raise RuntimeError(
                f"Ingestion failed with status {resp.status_code}: {resp.text}"
            )
        body = resp.json()
        conv_ids.extend(
            item["conversation_id"] for item in body.get("conversations", [])
        )
    return conv_ids


async def run_single_concurrent_load_test(
    client: httpx.AsyncClient,
    conv_ids: list[str],
    concurrency: int = 4,
) -> dict[str, Any]:
    """Execute concurrent single-conversation POST /api/v1/evaluations/{id} requests."""
    process = psutil.Process(os.getpid())
    rss_before_mb = process.memory_info().rss / (1024 * 1024)
    cpu_before = process.cpu_times()

    sem = asyncio.Semaphore(concurrency)

    async def _call_single(cid: str) -> tuple[bool, float]:
        async with sem:
            t0 = time.perf_counter()
            resp = await client.post(f"/api/v1/evaluations/{cid}", timeout=30.0)
            elapsed = (time.perf_counter() - t0) * 1000.0
            return resp.status_code == 200, elapsed

    wall_start = time.perf_counter()
    outcomes = await asyncio.gather(*(_call_single(cid) for cid in conv_ids))
    wall_s = time.perf_counter() - wall_start

    latencies_ms = [elapsed for _, elapsed in outcomes]
    succeeded = sum(1 for ok, _ in outcomes if ok)
    errors = len(outcomes) - succeeded

    cpu_after = process.cpu_times()
    rss_after_mb = process.memory_info().rss / (1024 * 1024)
    cpu_used_s = (cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system)

    total = len(conv_ids)
    return {
        "mode": "single_concurrent",
        "workload_size": total,
        "concurrency": concurrency,
        "succeeded": succeeded,
        "errors": errors,
        "error_rate_pct": round((errors / total) * 100.0, 3) if total else 0.0,
        "total_time_s": round(wall_s, 4),
        "throughput_conv_per_sec": round(succeeded / wall_s, 3) if wall_s > 0 else 0.0,
        "latency": compute_latency_stats(latencies_ms),
        "cpu_time_s": round(cpu_used_s, 4),
        "cpu_utilization_pct": round((cpu_used_s / wall_s) * 100.0, 2) if wall_s > 0 else 0.0,
        "rss_before_mb": round(rss_before_mb, 2),
        "rss_after_mb": round(rss_after_mb, 2),
        "rss_delta_mb": round(rss_after_mb - rss_before_mb, 2),
    }


async def run_batch_load_test(
    client: httpx.AsyncClient,
    conv_ids: list[str],
    batch_size: int = 100,
    max_workers: int = 4,
) -> dict[str, Any]:
    """Execute batch evaluation via POST /api/v1/evaluations/batch."""
    process = psutil.Process(os.getpid())
    rss_before_mb = process.memory_info().rss / (1024 * 1024)
    cpu_before = process.cpu_times()

    t0 = time.perf_counter()
    resp = await client.post(
        "/api/v1/evaluations/batch",
        json={
            "conversation_ids": conv_ids,
            "batch_size": batch_size,
            "max_workers": max_workers,
        },
        timeout=300.0,
    )
    wall_s = time.perf_counter() - t0

    cpu_after = process.cpu_times()
    rss_after_mb = process.memory_info().rss / (1024 * 1024)
    cpu_used_s = (cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system)

    if resp.status_code != 200:
        return {
            "mode": "batch",
            "workload_size": len(conv_ids),
            "batch_size": batch_size,
            "max_workers": max_workers,
            "succeeded": 0,
            "errors": len(conv_ids),
            "error_rate_pct": 100.0,
            "total_time_s": round(wall_s, 4),
            "throughput_conv_per_sec": 0.0,
            "http_status": resp.status_code,
        }

    body = resp.json()
    evaluated = int(body.get("evaluated", 0))
    failed = int(body.get("failed", 0))
    total = len(conv_ids)
    return {
        "mode": "batch",
        "workload_size": total,
        "batch_size": batch_size,
        "max_workers": max_workers,
        "succeeded": evaluated,
        "errors": failed,
        "error_rate_pct": round((failed / total) * 100.0, 3) if total else 0.0,
        "total_time_s": round(wall_s, 4),
        "throughput_conv_per_sec": round(evaluated / wall_s, 3) if wall_s > 0 else 0.0,
        "avg_ms_per_conv": round((wall_s * 1000.0) / total, 3) if total else 0.0,
        "cpu_time_s": round(cpu_used_s, 4),
        "cpu_utilization_pct": round((cpu_used_s / wall_s) * 100.0, 2) if wall_s > 0 else 0.0,
        "rss_before_mb": round(rss_before_mb, 2),
        "rss_after_mb": round(rss_after_mb, 2),
        "rss_delta_mb": round(rss_after_mb - rss_before_mb, 2),
    }


def compute_daily_capacity_analysis(
    measured_single_cps: float,
    measured_batch_cps: float,
    peak_rss_mb: float,
    max_tested_workload: int,
) -> dict[str, Any]:
    """Calculate theoretical vs measured daily capacity against 100,000 conversations/day."""
    target_daily = 100_000
    seconds_per_day = 86_400
    business_window_s = 28_800  # 8-hour peak window

    avg_required_cps = target_daily / seconds_per_day
    peak_8h_required_cps = target_daily / business_window_s
    peak_3x_required_cps = avg_required_cps * 3.0

    def _estimate(cps: float) -> dict[str, Any]:
        if cps <= 0:
            return {
                "measured_throughput_cps": 0.0,
                "estimated_time_for_100k_s": None,
                "estimated_time_for_100k_min": None,
                "extrapolated_daily_capacity": 0,
                "meets_100k_daily_avg": False,
                "meets_100k_8h_peak": False,
            }
        est_s = target_daily / cps
        return {
            "measured_throughput_cps": round(cps, 3),
            "estimated_time_for_100k_s": round(est_s, 2),
            "estimated_time_for_100k_min": round(est_s / 60.0, 2),
            "extrapolated_daily_capacity": int(cps * seconds_per_day),
            "meets_100k_daily_avg": cps >= avg_required_cps,
            "meets_100k_8h_peak": cps >= peak_8h_required_cps,
        }

    return {
        "target_daily_conversations": target_daily,
        "max_tested_workload_conversations": max_tested_workload,
        "required_avg_throughput_cps": round(avg_required_cps, 4),
        "required_peak_3x_throughput_cps": round(peak_3x_required_cps, 4),
        "required_peak_8h_window_cps": round(peak_8h_required_cps, 4),
        "single_concurrent_extrapolation": _estimate(measured_single_cps),
        "batch_extrapolation": _estimate(measured_batch_cps),
        "peak_observed_rss_mb": round(peak_rss_mb, 2),
        "note": (
            "Daily capacity figures are extrapolated from tested workloads up to "
            f"{max_tested_workload} conversations on a single node; in-memory storage "
            "must be backed by persistent DB eviction/pagination for sustained 100k/day."
        ),
    }


async def _run_load_test_suite_async(
    workloads: list[int],
    concurrency: int,
    batch_size: int,
) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    app = create_app()
    eval_routes.get_evaluation_service()

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        for size in workloads:
            records = generate_benchmark_conversations(size)
            for idx, rec in enumerate(records):
                rec["conversation_id"] = f"LOAD-{size}-{idx:06d}"

            t_ing = time.perf_counter()
            conv_ids = await _ingest_workload(client, records, chunk_size=500)
            ingest_s = time.perf_counter() - t_ing

            single_ids = conv_ids[: min(size, 500)]
            single_metrics = await run_single_concurrent_load_test(
                client, single_ids, concurrency=concurrency
            )
            single_metrics["ingestion_time_s"] = round(ingest_s, 4)
            runs.append(single_metrics)
            print(
                f"[load_test] workload={size} single_concurrent({len(single_ids)}): "
                f"{single_metrics['throughput_conv_per_sec']} conv/s, "
                f"p95={single_metrics['latency']['p95_ms']}ms",
                flush=True,
            )

            batch_metrics = await run_batch_load_test(
                client,
                conv_ids,
                batch_size=batch_size,
                max_workers=concurrency,
            )
            batch_metrics["ingestion_time_s"] = round(ingest_s, 4)
            runs.append(batch_metrics)
            print(
                f"[load_test] workload={size} batch({size}): "
                f"{batch_metrics['throughput_conv_per_sec']} conv/s, "
                f"time={batch_metrics['total_time_s']}s",
                flush=True,
            )

    single_runs = [r for r in runs if r["mode"] == "single_concurrent"]
    batch_runs = [r for r in runs if r["mode"] == "batch"]
    best_single_cps = max((r["throughput_conv_per_sec"] for r in single_runs), default=0.0)
    best_batch_cps = max((r["throughput_conv_per_sec"] for r in batch_runs), default=0.0)
    peak_rss_mb = max((r.get("rss_after_mb", 0.0) for r in runs), default=0.0)
    max_tested = max((r["workload_size"] for r in batch_runs), default=0)

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "config": {
            "workloads": workloads,
            "concurrency": concurrency,
            "batch_size": batch_size,
        },
        "runs": runs,
        "daily_capacity_analysis": compute_daily_capacity_analysis(
            measured_single_cps=best_single_cps,
            measured_batch_cps=best_batch_cps,
            peak_rss_mb=peak_rss_mb,
            max_tested_workload=max_tested,
        ),
    }


def run_load_test_suite(
    workloads: list[int] | None = None,
    concurrency: int = 4,
    batch_size: int = 100,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Run single-concurrent and batch load tests across specified workload sizes."""
    _install_sandbox_safe_event_loop_policy()
    sizes = workloads or [100, 1000, 5000, 10000]
    report = asyncio.run(_run_load_test_suite_async(sizes, concurrency, batch_size))
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    """CLI entry point for VoiceGuard load tests."""
    parser = argparse.ArgumentParser(description="Run VoiceGuard load tests.")
    parser.add_argument(
        "--workloads",
        type=int,
        nargs="+",
        default=[100, 1000, 5000, 10000],
        help="Workload sizes to test (default: 100 1000 5000 10000).",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=4,
        help="Concurrent workers (default: 4).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=100,
        help="Batch chunk size (default: 100).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="reports/load_test_results.json",
        help="Output JSON path (default: reports/load_test_results.json).",
    )
    args = parser.parse_args()

    out_path = Path(args.output)
    report = run_load_test_suite(
        workloads=args.workloads,
        concurrency=args.concurrency,
        batch_size=args.batch_size,
        output_path=out_path,
    )
    print(f"Load test completed. Saved report to {out_path}")
    print(json.dumps(report["daily_capacity_analysis"], indent=2))


if __name__ == "__main__":
    main()
