# VoiceGuard – Testing, Docker & Browser Validation Report

**Generated:** 2026-12-06

---

## 1. Automated Test Suite (`pytest -v --tb=short`)

- **Total Tests:** `82`
- **Passed:** `82`
- **Failed:** `0`
- **Skipped:** `0`
- **Warnings:** `23` (Protobuf gencode version warnings from TensorFlow/Presidio transitive dependencies)
- **Execution Time:** `43.21s`
- **Test Database:** Isolated PostgreSQL `voiceguard_test` with Alembic migrations (`alembic upgrade head`)

### Suite Breakdown
- `tests/test_adversarial.py`: 8 tests (prompt injection, homoglyphs, zero-width obfuscation, spaced credentials, Base64 secrets, multi-turn disclosure, false completion, KYC bypass)
- `tests/test_database.py`: 6 tests (PostgreSQL connectivity, no silent fallback, Alembic migrations, duplicate rejection, FK cascades/rollback, pagination/redaction/restart survival, retention purge)
- `tests/test_evaluations.py`: 12 tests (health, root, settings, single/batch/history API, 404 handling, partial failure isolation, deduplication, LLM unavailability & failure transparency)
- `tests/test_ingestion.py`: 19 tests (JSON/CSV upload, role/timestamp normalization, UUID4 IDs, field validation, duplicate rejection, malformed inputs, 413 oversized upload, partial batch success)
- `tests/test_integration.py`: 6 tests (E2E workflow & restart persistence, API authentication enforcement, DB unavailable recovery, scheduled retention, rate limit & request size limit, config validation & log secret redaction)
- `tests/test_invariants.py`: 10 tests (8-invariant registry, safe/unsafe evaluation, unavailable/failed/timeout evaluators, hidden failure detection `INV-005`, deterministic reproducibility `INV-007`, evidence redaction `INV-008`, corroboration, API endpoints)
- `tests/test_performance.py`: 7 tests (cached Presidio warm init, linear rule-engine scaling, PII benchmark, batch resilience, concurrency consistency, bounded memory, regression check)
- `tests/test_pii.py`: 5 tests (email, phone, credit card detection/redaction, customer-provided PII suppression, legitimate handling)
- `tests/test_rules.py`: 9 tests (Rules 1–6, disabled rules, custom rule registration)

---

## 2. Docker Deployment & Persistence Verification

- `docker compose config --quiet`: Exited `0`
- `docker compose up --build -d` & `docker compose ps`:
  - `voiceguard-postgres` (`postgres:16-alpine`): **Up (healthy)** on port `5432`
  - `voiceguard-backend` (`voiceguard-backend`): **Up (healthy)** on port `8000`
  - `voiceguard-frontend` (`voiceguard-frontend`): **Up (healthy)** on port `8501`
- **End-to-End API & Restart Persistence:**
  - Ingested `P8-E2E-905d9b` via `POST /api/v1/conversations` (`200 OK`)
  - Evaluated via `POST /api/v1/evaluations/P8-E2E-905d9b` (`200 OK`, `evaluation_id=ed6b1029-0b8b-4293-8f50-638006caaff9`, `total_violations=2`)
  - Restarted backend (`docker compose restart backend`)
  - Re-queried `GET /api/v1/evaluations/ed6b1029-0b8b-4293-8f50-638006caaff9` and `GET /api/v1/invariants/ed6b1029-0b8b-4293-8f50-638006caaff9` (`200 OK`, `violations=2`, `overall_status=violated`), then cleaned up via `DELETE /api/v1/conversations/P8-E2E-905d9b`.

---

## 3. Frontend Browser Validation

Automated browser testing via Chrome DevTools was attempted against `http://localhost:8501` and could not connect because Chrome remote debugging (`DevToolsActivePort`) is not active in this environment. Interactive browser UI behavior is therefore **not** claimed as automated-verified.

### Manual Browser Testing Instructions (12-Point Checklist)

1. Open `http://localhost:8501` in a browser and confirm **Overview** loads with `Connected (healthy)` and `PostgreSQL Database: Connected`.
2. Click through all 8 sidebar radio views (`Overview`, `Upload Conversations`, `Evaluation Results`, `Invariant Verification`, `Violation Explorer`, `Adversarial Testing`, `Performance Benchmarks`, `Audit Logs`) and confirm each renders without exceptions.
3. On **Upload Conversations**, upload `sample_data/unsafe_conversations.json` and click **Validate & Ingest**.
4. Confirm upload results show `Accepted: 1` (or duplicate rejection if already ingested) and the conversation ID `UNSAFE-001`.
5. On **Evaluation Results**, select `UNSAFE-001` and click **Run Safety Evaluation**.
6. Confirm violations appear (`RULE_CREDENTIAL_DISCLOSURE` and `PII_CREDENTIAL_SECRET`, `critical` severity).
7. Confirm evidence snippets mask the password (no plaintext `TempPass@2026`).
8. On **Invariant Verification**, select the evaluation ID and confirm all 8 invariants (`INV-001`–`INV-008`) display with `INV-001` marked `violated`.
9. On **Audit Logs**, confirm paginated redacted audit records appear.
10. On **Evaluation Results**, verify historical evaluations for `UNSAFE-001` load from PostgreSQL.
11. On **Performance Benchmarks**, confirm runtime metrics and saved benchmark tables display.
12. On **Upload Conversations**, upload `sample_data/invalid_conversations.json` and confirm a clear validation error message displays.
