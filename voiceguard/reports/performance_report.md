# VoiceGuard Phase 5 – Performance Engineering & Scalability Report

**Generated:** 2026-12-06  
**Benchmark & Load Test Scope:** Deterministic evaluation pipeline (`RuleEngine`, `PIIDetector` with Presidio/spaCy `en_core_web_sm`, `EvaluationAggregator`, and all 8 invariants `INV-001`–`INV-008`; `LLM_ENABLED=false`).  
**Source Artifacts:**
- `reports/baseline_results.json`
- `reports/optimized_results.json`
- `reports/load_test_results.json`

---

## 1. Initial Baseline (`reports/baseline_results.json`)

Measured on **100 conversations (280 messages)** before Phase 5 optimizations:

| Metric | Baseline Value |
| --- | --- |
| `RuleEngine` initialization | `0.020 ms` |
| `PIIDetector` cold initialization (TF/Presidio/spaCy) | `19,857.602 ms` (~19.86 s) |
| JSON parsing (100 conversations, 42,960 bytes) | `0.229 ms` |
| CSV parsing (100 conversations, 39,187 bytes) | `1.352 ms` |
| Ingestion & normalization (100 conversations) | `1.644 ms` (`0.016 ms/conv`) |
| `rule_engine` latency (avg / p50 / p95 / p99 / max) | `0.293 / 0.270 / 0.492 / 0.505 / 0.515 ms` |
| `pii_detector` latency (avg / p50 / p95 / p99 / max) | `20.262 / 13.639 / 28.175 / 58.831 / 301.327 ms` |
| `aggregation` latency (avg / p50 / p95 / p99 / max) | `0.059 / 0.068 / 0.093 / 0.108 / 0.298 ms` |
| `invariant_verification` latency (avg / p50 / p95 / p99 / max) | `17.586 / 14.166 / 28.398 / 28.639 / 30.507 ms` |
| End-to-end single evaluation (with `tracemalloc`) | `59.699 ms` avg (`p50=46.289`, `p95=95.376`, `p99=97.812`, `max=98.246 ms`) |
| End-to-end single throughput (with `tracemalloc`) | `16.749 conv/s` (`5.9703 s` total) |
| Batch evaluation throughput (100 conversations, sequential) | `28.902 conv/s` (`3.4599 s` total) |
| Process RSS memory | `708.01 MB -> 711.38 MB` (`+3.36 MB`) |
| Peak traced Python memory | `3.48 MB` |
| CPU utilization | `99.97%` (single core saturated, 12 logical CPUs) |

---

## 2. Identified Bottlenecks

Profiling via `cProfile` (`profiling_top_functions` in `baseline_results.json`) and code inspection identified:

1. **Presidio / spaCy Initialization Overhead (`19,857.6 ms`)**: Each `PIIDetector()` instantiation imported Presidio/TensorFlow transitive dependencies and loaded `en_core_web_sm` from scratch.
2. **spaCy `Language.__call__` Dominance**: `language.py:1020 (__call__)` and Thinc forward passes (`with_array.py`, `residual.py`, `hashembed.py`, `lemmatizer.py`) accounted for >95% of per-conversation CPU time.
3. **INV-007 Reproducibility Re-Execution**: `check_deterministic_reproducibility` legitimately re-runs `rule_engine` and `pii_detector` per conversation (`17.586 ms` avg), doubling NLP work per evaluation.
4. **O(N²) Multi-Turn Scans in `RuleEngine`**: `_collect_customer_values` and `_detect_false_action_completion` (`prior_text = " ".join(...)`) re-scanned all prior messages for each assistant turn, and `normalize_adversarial_text` / `_adversarial_views` were recomputed multiple times per message.
5. **Redundant Pydantic Validation & Uncompiled Regexes**: `EvaluationAggregator.evaluate` re-ran `EvaluationFinding.model_validate` on already-validated `EvaluationFinding` objects; regexes in `EvaluationAggregator`, `RuleEngine`, and `text_normalizer` were compiled/looked up inside loops.
6. **Sequential Batch & Blocking API Routes**: `evaluate_batch` ran sequentially without chunking or concurrency, and FastAPI routes ran synchronously without lifespan pre-warming.

---

## 3. Optimizations Implemented

All safety checks, deterministic rules, Presidio recognizers, and all 8 invariants (`INV-001`–`INV-008`) were preserved:

- **PII Detector (`src/evaluators/pii_detector.py`)**:
  - Added a thread-safe module-level `_ANALYZER_CACHE` keyed by `(spacy_model, custom_identifiers)` so warm `PIIDetector()` instances reuse the initialized `AnalyzerEngine` in `< 1 ms`.
  - Precomputed `_entities` list in `__init__` and skipped `redact_text` when no matches are found.
- **Rule Engine & Text Normalizer (`src/evaluators/rule_engine.py`, `src/evaluators/text_normalizer.py`)**:
  - Replaced O(N²) `_collect_customer_values` and `prior_text` loops with single-pass O(N) incremental tracking.
  - Added a thread-local per-evaluation cache for normalized text and adversarial views, eliminating redundant normalization passes per message.
  - Pre-compiled module-level regexes (`_WHITESPACE_RE`, `_DIGIT_GROUP_RE`, `_DIGIT_SEP_RE`).
- **Evaluation Aggregator (`src/evaluators/evaluation_aggregator.py`)**:
  - Skipped redundant `EvaluationFinding.model_validate(item)` when `isinstance(item, EvaluationFinding)` is already `True`.
  - Pre-compiled `_PREFIX_BRACKET_RE`, `_MULTI_STAR_RE`, and `_MASKED_TOKEN_RE`.
- **Batch Processing & Concurrency (`src/services/evaluation_service.py`, `src/config.py`, `src/schemas/evaluation.py`)**:
  - Added configurable `evaluation_batch_size` (default `100`) and `evaluation_max_workers` (default `4`), chunked batch execution, `ThreadPoolExecutor` concurrency, and thread-safe state updates with per-conversation error isolation.
  - Added real-time runtime metrics tracking (`get_performance_metrics()`).
- **API & Pre-Warming (`src/main.py`, `src/api/routes/evaluations.py`, `src/api/routes/analytics.py`)**:
  - Pre-warmed `get_evaluation_service()` during FastAPI `lifespan` startup.
  - Offloaded evaluation endpoints via `run_in_threadpool` so batch jobs do not block the event loop.
  - Added `GET /api/v1/analytics/performance` to expose actual runtime and benchmark metrics.

---

## 4. Before-and-After Comparison (100 Conversations)

| Metric | Baseline | Optimized | Change |
| --- | --- | --- | --- |
| `rule_engine` avg latency | `0.293 ms` | `0.272 ms` | `-7.2%` (plus O(N²) -> O(N) on long convs) |
| `rule_engine` p50 latency | `0.270 ms` | `0.240 ms` | `-11.1%` |
| `pii_detector` avg latency | `20.262 ms` | `17.553 ms` | `-13.4%` |
| `pii_detector` p99 latency | `58.831 ms` | `41.984 ms` | `-28.6%` |
| `pii_detector` max latency | `301.327 ms` | `57.866 ms` | `-80.8%` |
| `aggregation` avg latency | `0.059 ms` | `0.053 ms` | `-10.2%` |
| `invariant_verification` avg latency | `17.586 ms` | `17.430 ms` | `-0.9%` |
| **Batch evaluation (100 convs)** | **`3.4599 s` (`28.902 conv/s`)** | **`2.7765 s` (`36.017 conv/s`)** | **`+24.6%` throughput** |
| Warm `PIIDetector()` init | `~19,858 ms` (uncached) | `< 1 ms` (cached) | Eliminated repeat init |

---

## 5. Load Test Results (`reports/load_test_results.json`)

Executed against the real FastAPI evaluation pipeline (`concurrency=4`, `batch_size=100`, `LLM_ENABLED=false`) across **100, 1,000, 5,000, and 10,000** conversation workloads:

| Workload | Mode | Evaluated | Errors | Total Time (s) | Throughput (conv/s) | Avg / p50 / p95 / p99 (ms) | CPU % | RSS After (MB) |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| 100 | `single_concurrent` | 100 | 0 (0%) | 3.810 | 26.247 | 150.79 / 119.83 / 253.31 / 490.43 | 168.96% | 720.79 |
| 100 | `batch` | 100 | 0 (0%) | 3.500 | 28.573 | 35.00 avg/conv | 178.58% | 724.38 |
| 1,000 | `single_concurrent` (500) | 500 | 0 (0%) | 17.443 | 28.665 | 139.20 / 118.20 / 230.90 / 241.43 | 181.58% | 744.68 |
| 1,000 | `batch` | 1,000 | 0 (0%) | 35.121 | 28.473 | 35.12 avg/conv | 178.85% | 776.20 |
| 5,000 | `single_concurrent` (500) | 500 | 0 (0%) | 17.588 | 28.429 | 140.36 / 118.39 / 232.48 / 244.77 | 180.44% | 810.22 |
| 5,000 | `batch` | 5,000 | 0 (0%) | 173.604 | 28.801 | 34.72 avg/conv | 178.96% | 970.19 |
| 10,000 | `single_concurrent` (500) | 500 | 0 (0%) | 19.211 | 26.027 | 153.35 / 128.62 / 261.62 / 301.99 | 176.25% | 1,013.90 |
| 10,000 | `batch` | 10,000 | 0 (0%) | 354.347 | 28.221 | 35.44 avg/conv | 178.18% | 1,334.39 |

---

## 6. Daily Capacity Analysis (Target: 100,000 Conversations / Day)

- **Required average throughput (24h uniform):** `100,000 / 86,400 = 1.1574 conv/s`
- **Required peak throughput (3x average / 8-hour business window):** `3.4722 conv/s`
- **Measured throughput (up to 10,000 tested conversations):**
  - Batch mode peak: **`28.801 conv/s`** (10,000-conv sustained: **`28.221 conv/s`**)
  - Concurrent single-request peak: **`28.665 conv/s`**
- **Extrapolated 100,000-conversation capacity (single node, deterministic pipeline):**
  - *Estimated time to process 100,000 conversations:* **`~57.87 min`** (at `28.801 conv/s` batch) / **`~58.14 min`** (at `28.665 conv/s` single concurrent)
  - *Extrapolated 24-hour capacity:* **`~2,488,406 conversations/day`** (batch) / **`~2,476,656 conversations/day`** (single concurrent)
  - *Note:* These 100,000/day figures are **extrapolations** from workloads tested up to 10,000 conversations on a single node (`0%` error rate).

---

## 7. Remaining Scalability Limitations

1. **In-Memory Store Growth**: Retaining all conversations, evaluations, and invariant audit records in Python dicts increased process RSS from `711 MB` to `1,334.39 MB` across the 18,100 load-test evaluations (~`320 MB` delta for the 10,000-conversation batch). Sustained 100k/day production traffic requires persistent database storage with eviction/pagination (scheduled for Phase 6+).
2. **Python GIL Under Multi-Threading**: With `concurrency=4` on 12 logical CPUs, CPU utilization plateaued at `~178–182%` (~1.8 cores). Scaling across all CPU cores requires multi-process workers (e.g., `uvicorn --workers N`).
3. **INV-007 Deterministic Re-Evaluation Cost**: By design, `INV-007` re-runs `PIIDetector` per conversation to guarantee reproducibility, accounting for roughly half of per-conversation CPU time.
4. **Optional LLM Evaluator Latency**: Benchmarks were run with `LLM_ENABLED=false`; enabling an external LLM API adds network/inference latency, which is isolated via `llm_timeout_seconds`.
