# VoiceGuard – Performance Validation Report

**Generated:** 2026-12-06  
**Source Artifacts:**
- `reports/baseline_results.json` (Phase 5 initial baseline, in-memory)
- `reports/optimized_results.json` (Phase 5 optimized, in-memory)
- `reports/load_test_results.json` (Phase 5 load test up to 10,000 conversations, in-memory)
- `reports/phase8_benchmark_results.json` (Phase 8 pipeline benchmark with live PostgreSQL 16 persistence)
- `reports/phase8_db_benchmark_results.json` (Phase 8 PostgreSQL repository benchmark)

---

## 1. Component & Pipeline Benchmark Comparison (100 Conversations)

> **Configuration Note:** Phase 5 (`baseline_results.json`, `optimized_results.json`) measured the in-memory evaluation pipeline, whereas Phase 8 (`phase8_benchmark_results.json`) measured the **full PostgreSQL-persisted pipeline** (`alembic` schema + SQLAlchemy 2.x commits for conversations, evaluations, findings, unique incidents, invariant results, and audit records). Both ran with `LLM_ENABLED=false` and `en_core_web_sm`.

| Metric | Phase 5 Baseline (In-Memory) | Phase 5 Optimized (In-Memory) | Phase 8 Current (PostgreSQL) |
| --- | ---: | ---: | ---: |
| `rule_engine` avg latency | `0.293 ms` | `0.272 ms` | `0.283 ms` |
| `pii_detector` avg latency | `20.262 ms` | `17.553 ms` | `18.759 ms` |
| `aggregation` avg latency | `0.059 ms` | `0.053 ms` | `0.055 ms` |
| `invariant_verification` avg latency | `17.586 ms` | `17.430 ms` | `18.472 ms` |
| End-to-end single eval avg | `59.699 ms` (`16.75 conv/s`) | — | `90.618 ms` (`11.04 conv/s`, incl. DB commit) |
| Batch eval (100 convs) | `3.460 s` (`28.90 conv/s`) | `2.777 s` (`36.02 conv/s`) | `3.521 s` (`28.40 conv/s`, incl. DB commit) |
| Process RSS delta (100 convs) | `+3.36 MB` | — | `+0.24 MB` (`733.20 -> 733.43 MB`) |

## 2. Phase 8 PostgreSQL Persistence Benchmark (`reports/phase8_db_benchmark_results.json`)

Measured against live Dockerized PostgreSQL 16 (`100` benchmark conversations):

| Operation | Sample Size | Avg / Throughput | p50 | p95 | p99 |
| --- | ---: | --- | ---: | ---: | ---: |
| Batch conversation ingestion | 100 | `182.63 ms` (`547.55 conv/s`) | — | — | — |
| Single conversation insert | 10 | `8.25 ms` | `8.15 ms` | `9.27 ms` | `9.65 ms` |
| Single conversation retrieval | 100 | `3.07 ms` | `2.93 ms` | `3.71 ms` | `4.62 ms` |
| Evaluation + full DB persistence | 50 | `103.83 ms` | `85.28 ms` | `147.07 ms` | `233.08 ms` |
| Paginated conversation list | 5 pages | `7.47 ms` | `6.79 ms` | `11.09 ms` | `11.91 ms` |
| Evaluation lookup by ID | 20 | `15.06 ms` | `13.54 ms` | `15.94 ms` | `38.01 ms` |
| Process RSS memory | — | `+14.81 MB` (`724.63 -> 739.44 MB`) | — | — | — |

## 3. Scalability Summary (`reports/load_test_results.json`)

- Phase 5 load tests verified `0%` error rate up to **10,000 conversations** (`28.221 conv/s` batch throughput, `354.347 s` total).
- With PostgreSQL persistence enabled in Phase 8, batch throughput on 100 conversations is **`28.40 conv/s`** while keeping process RSS growth near zero (`+0.24 MB`).
