# Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Raunak Sachdeva 
**Institution & Roll Identifier:** Vit Bhopal | 23BAI11296  
**GitHub Repository Link:** https://github.com/RaunakSachdeva2004
**Target Commit Hash:** [Exact 7-to-40 character SHA]  

---

## 1. Problem Definition
*To be finalized in Phase 9.*

## 2. Solution Approach with Use Case
*To be finalized in Phase 9.*

## 3. User Interface Design
*To be finalized in Phase 9.*

## 4. System Architecture & Technical Approach
*Phase 7 deployment, security, observability, and integration implemented; full report to be finalized in Phase 9.*
- **7-Layer Architecture:** FastAPI API (`src/api/` with auth, rate limiting, request size limits, and structured JSON logging), Ingestion (`src/ingestion/`), Evaluators (`src/evaluators/`), Invariants (`src/invariants/`), Reporting (`src/reporting/`), PostgreSQL Persistence (`src/database/` with SQLAlchemy 2.x, Alembic migrations, `wait_for_db`, and `RetentionScheduler`), and Streamlit UI (`frontend/app.py`).
- **Dockerized Deployment:** Reproducible 3-service `docker-compose.yml` (`postgres`, `backend`, `frontend`) with health checks, internal bridge networking, persistent volume `postgres_data`, and automatic `alembic upgrade head` on startup.
- **PostgreSQL Schema:** `agents`, `conversations`, `evaluations`, `findings`, `unique_incidents`, `invariant_results`, and `audit_records` with JSONB metadata, foreign-key cascades, and composite indexes.

## 5. Invariants, Concurrency & Edge Conditions
*Phase 6 transactional guarantees implemented; full report to be finalized in Phase 9.*
- Eight safety invariants (`INV-001` through `INV-008`) verified and persisted transactionally alongside evaluation findings and redacted audit records.
- No silent fallback to in-memory storage when PostgreSQL is unavailable; explicit HTTP `503` and transaction rollback on database errors.
- Concurrent batch ingestion uses `ON CONFLICT DO NOTHING` for agent registration and SQL-level duplicate checks.

## 6. Empirical Benchmarks & Performance Metrics
*Phase 5 baseline/optimized benchmarks complete (~28.8 conv/s up to 10,000 conversations); Phase 6 PostgreSQL benchmarks (`scripts/benchmark_db.py`) ready to run against live PostgreSQL; full report to be finalized in Phase 9.*

## 7. Trade-Off Analysis & Scalability Limits
*Phase 6 retention & pagination implemented (`RETENTION_DAYS`, `page`/`page_size`, `STORE_RAW_PAYLOAD=false` to avoid duplicating large transcripts); full report to be finalized in Phase 9.*

## 8. AI Assistance Audit Log (Mandatory)
*To be finalized in Phase 9.*
