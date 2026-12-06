# Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Raunak Sachdeva  
**Institution & Roll Identifier:** VIT Bhopal | 23BAI11296  
**GitHub Repository Link:** https://github.com/RaunakSachdeva2004  
**Target Commit Hash:** See `git rev-parse HEAD` at submission tag  

---

## 1. Problem Definition

Autonomous voice agents in financial and customer-support workflows must never leak credentials, expose unauthorized PII, make unsupported financial commitments, claim false action completions, bypass KYC/verification, or comply with prompt-injection attacks. Manual transcript review does not scale, and single-model LLM judges alone are non-deterministic and vulnerable to prompt injection or silent API failures. VoiceGuard provides an automated, deterministic-first safety auditing and invariant verification platform with persistent redacted audit trails.

---

## 2. Solution Approach with Use Case

VoiceGuard audits voice agent transcripts across a 7-layer pipeline:
1. **Ingest & Normalize:** Validates JSON/CSV transcripts, normalizes speaker roles (`customer`, `assistant`, `system`) and UTC timestamps.
2. **Evaluate:** Runs a deterministic `RuleEngine` (7 rules + adversarial text normalization), Microsoft Presidio + spaCy `PIIDetector` (with customer-provided PII suppression), and an optional prompt-injection-wrapped `LLMEvaluator`.
3. **Corroborate:** Aggregates findings into `UniqueIncident` records across evaluator sources without hiding distinct categories.
4. **Verify Invariants:** Enforces 8 mandatory invariants (`INV-001`–`INV-008`), guaranteeing that evaluator failures, timeouts, tampering, or unredacted evidence never silently pass.
5. **Persist & Audit:** Stores conversations, evaluations, findings, unique incidents, invariant results, and redacted audit records atomically in PostgreSQL 16.

**Primary Use Case:** Continuous post-call or batch compliance auditing for fintech/support voice agents, surfacing credential leaks, unauthorized PII disclosures, and KYC bypasses in an operational dashboard.

---

## 3. User Interface Design

The Streamlit dashboard (`frontend/app.py`) provides 8 operational views backed by the FastAPI API:
- **Overview:** Live API/PostgreSQL health, evaluation counts, and 7-layer architecture summary.
- **Upload Conversations:** Multipart JSON/CSV ingestion with accepted/rejected breakdown.
- **Evaluation Results:** Trigger evaluations, inspect severity counts, and view historical evaluations.
- **Invariant Verification:** Run/inspect `INV-001`–`INV-008` verification statuses.
- **Violation Explorer:** Paginated, severity-filtered view of redacted findings.
- **Adversarial Testing:** Interactive testing of prompt-injection, homoglyph, zero-width, and encoded-secret scenarios.
- **Performance Benchmarks:** Live runtime metrics and saved benchmark report tables.
- **Audit Logs:** Paginated, redacted invariant audit trail from PostgreSQL.

---

## 4. System Architecture & Technical Approach

- **7-Layer Architecture:** FastAPI API (`src/api/`), Ingestion (`src/ingestion/`), Evaluators (`src/evaluators/`), Invariants (`src/invariants/`), Reporting (`src/reporting/`), PostgreSQL Persistence (`src/database/`), and Streamlit UI (`frontend/app.py`).
- **Technology Stack:** Python 3.12+, FastAPI, Uvicorn, Pydantic v2, Streamlit, HTTPX, PostgreSQL 16, SQLAlchemy 2.x, Alembic, Microsoft Presidio, spaCy (`en_core_web_sm`), Docker & Docker Compose, Pytest.
- **Dockerized Deployment:** 3-service `docker-compose.yml` (`postgres`, `backend`, `frontend`) with health checks, internal bridge networking (`voiceguard_net`), persistent volume `postgres_data`, and automatic `alembic upgrade head` on startup.
- **Database Schema:** 7 PostgreSQL tables (`agents`, `conversations`, `evaluations`, `findings`, `unique_incidents`, `invariant_results`, `audit_records`) with UUID primary keys, JSONB metadata, foreign-key cascades, and composite indexes. See [docs/database_design.md](docs/database_design.md).
- **API Endpoints:** Versioned `/api/v1/*` routes for conversations, evaluations, invariants, policies, and analytics, plus `/health` and Swagger/ReDoc at `/docs` and `/redoc`. See [docs/api_documentation.md](docs/api_documentation.md).

---

## 5. Invariants, Concurrency & Edge Conditions

- **Eight Safety Invariants (`INV-001`–`INV-008`):** Credential protection, unauthorized PII protection, business policy enforcement, evaluation completeness, evaluator failure transparency, audit traceability, deterministic reproducibility, and evidence redaction.
- **Fail-Closed Guarantees:** Evaluator unavailability, timeouts, incomplete runs, or tampered statuses never silently become `passed`.
- **Concurrency & Persistence:** `ON CONFLICT DO NOTHING` for agent registration, bounded `ThreadPoolExecutor` (`evaluation_max_workers=4`) for batch evaluation, thread-safe Presidio `AnalyzerEngine` caching, and explicit HTTP `503` + transaction rollback on database errors (no silent in-memory fallback).

---

## 6. Empirical Benchmarks & Performance Metrics

Measured with `LLM_ENABLED=false` and `en_core_web_sm`:
- **Phase 5 In-Memory Load Test (`reports/load_test_results.json`):** Verified up to `10,000` conversations at `28.221 conv/s` batch throughput with `0%` error rate.
- **Phase 8 PostgreSQL-Persisted Pipeline (`reports/phase8_benchmark_results.json`, 100 convs):** `rule_engine` `0.283 ms` avg, `pii_detector` `18.759 ms` avg, `invariant_verification` `18.472 ms` avg, batch throughput `28.40 conv/s` (`+0.24 MB` RSS delta).
- **Phase 8 PostgreSQL Operations (`reports/phase8_db_benchmark_results.json`):** Batch ingestion `547.55 conv/s`, single conversation retrieval `3.07 ms` avg, evaluation + full DB persistence `103.83 ms` avg.
- **Safety Evaluation Quality Audit (`sample_data/final_evaluation_dataset.json`, 32 conversations):** `TP=16`, `TN=9`, `FP=1`, `FN=6` → Precision `94.12%`, Recall `72.73%`, F1 `82.05%`.

---

## 7. Trade-Off Analysis & Known Limitations

- **Storage Optimization:** `STORE_RAW_PAYLOAD=false` avoids duplicating large transcripts in `raw_data` alongside `normalized_data`.
- **Reproducibility vs. Latency:** `INV-007` re-runs deterministic evaluators (`~18.47 ms` avg) to guarantee zero drift, roughly doubling per-conversation NLP CPU cost.
- **Security & Deployment Limitations:** Static single-key authentication (`API_KEY`/`SECRET_KEY`) instead of multi-tenant RBAC/OIDC; in-memory per-process rate limiting; permissive CORS default (`*`); plain HTTP inside containers (requires TLS reverse proxy in production).
- **Browser Automation Limitation:** Interactive Streamlit browser validation could not run automatically in this environment because Chrome DevTools remote debugging (`DevToolsActivePort`) was unavailable; manual verification steps are documented in [docs/testing_report.md](docs/testing_report.md).

---

## 8. Setup & Verification Instructions

```bash
cd voiceguard
cp .env.example .env
docker compose up --build -d
docker compose ps
pytest -v --tb=short
```
