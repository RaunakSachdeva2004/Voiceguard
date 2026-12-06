# VoiceGuard – System Design & Module Breakdown

## 1. Design Principles

- **Fail-Closed Safety & Transparency:** Evaluator unavailability, timeouts, or exceptions never silently convert into `passed` results. `EvaluationAggregator` marks overall status as `partial` or `failed`, and `INV-004`/`INV-005` surface incomplete or hidden failures.
- **Zero Silent Persistence Fallback:** PostgreSQL is required for persistence. Database connection or transaction errors roll back cleanly and return HTTP `503 Service Unavailable`.
- **Deterministic Reproducibility (`INV-007`):** Deterministic evaluators (`RuleEngine` and `PIIDetector`) are re-executed during invariant verification to verify zero drift against persisted findings.
- **Privacy-by-Default Redaction (`INV-008`):** Sensitive tokens (passwords, API keys, credit cards, emails, phone numbers, Aadhaar numbers) are masked in finding evidence, invariant references, audit records, and structured logs.

## 2. Directory & Module Responsibilities

| Module / Path | Responsibility |
|---|---|
| `src/main.py` | FastAPI app factory, middleware stack, lifespan pre-warming, and `RetentionScheduler` lifecycle. |
| `src/config.py` | Pydantic Settings (`Settings`), `validate_startup_config()`, and `get_settings()` cache. |
| `src/observability.py` | `StructuredJsonFormatter`, `SensitiveDataFilter`, and `ContextVar` correlation (`request_id`, `conversation_id`, `evaluation_id`). |
| `src/api/security.py` | Constant-time (`hmac.compare_digest`) `Bearer` / `X-API-Key` authentication dependency (`require_api_auth`). |
| `src/api/middleware.py` | `RequestContextMiddleware`, `RequestSizeLimitMiddleware`, and `RateLimitMiddleware`. |
| `src/api/routes/` | Modular routers for `health`, `conversations`, `evaluations`, `invariants`, `policies`, and `analytics`. |
| `src/ingestion/` | `parser.py` (JSON/CSV), `validator.py` (field & size checks), and `normalizer.py` (role & UTC normalization). |
| `src/evaluators/` | `rule_engine.py`, `pii_detector.py`, `llm_evaluator.py`, `text_normalizer.py`, `evaluation_aggregator.py`, `risk_scorer.py`. |
| `src/invariants/` | `registry.py` (`InvariantRegistry`), `invariant_checker.py` (`InvariantVerificationEngine`), `redaction.py`. |
| `src/reporting/` | `report_generator.py` for structured evaluation summaries. |
| `src/services/` | `ingestion_service.py`, `evaluation_service.py` (thread-pool batching & metrics), `invariant_service.py`, `retention_scheduler.py`. |
| `src/database/` | `connection.py`, `models.py` (7 ORM tables), `wait_for_db.py`, and `repositories/` (`conversations`, `evaluations`, `findings`, `audits`). |
| `frontend/app.py` | Multi-view Streamlit dashboard communicating with FastAPI over HTTP. |

## 3. Concurrency & Scalability Architecture

- **Thread-Safe Presidio Caching:** `PIIDetector` caches the initialized `AnalyzerEngine` in `_ANALYZER_CACHE` keyed by `(spacy_model, custom_identifiers)`, reducing subsequent initializations from ~20 s to `< 1 ms`.
- **FastAPI Lifespan Pre-Warming:** `lifespan()` pre-initializes `EvaluationService` at startup so the first HTTP evaluation request incurs no cold-start penalty.
- **Non-Blocking Route Execution:** CPU-bound evaluation routes offload work via `starlette.concurrency.run_in_threadpool`, while `EvaluationService.evaluate_batch` uses a bounded `ThreadPoolExecutor` (`evaluation_max_workers`, default `4`) with chunking (`evaluation_batch_size`, default `100`).
- **Database Concurrency:** Agent registration uses PostgreSQL `INSERT ... ON CONFLICT DO NOTHING`, and batch ingestion performs set-based duplicate checks prior to insert.
