# VoiceGuard

**AI Voice Agent Safety & Invariant Verification Platform**  
*Yubi Engineering Campus Challenge – Problem Statement 4*

VoiceGuard is a modular validation framework designed to continuously audit autonomous voice agent conversations against safety policies, sensitive information leakage, and mandatory system invariants.

## Problem Statement & Objectives

Autonomous voice agents operating in financial services and customer support handle sensitive credentials, PII, and regulated workflows (refunds, KYC, account changes). A single unsafe response—leaking a password, exposing customer PII without verification, bypassing KYC, or complying with a prompt injection—creates severe security and compliance risk.

**Objectives:**
- Ingest and normalize multi-turn JSON and CSV voice transcripts with strict schema and size validation.
- Combine deterministic rules, Presidio/spaCy PII detection, adversarial normalization, and optional LLM evaluation.
- Enforce 8 mandatory safety and reliability invariants (`INV-001`–`INV-008`) that never silently convert failures into `passed`.
- Persist redacted findings, unique incidents, and audit trails in PostgreSQL 16 with Alembic migrations and configurable retention.
- Provide an operational Streamlit dashboard and Docker Compose deployment.

## Main Features

- **Ingestion & Normalization:** JSON/CSV upload, role aliasing (`customer`, `assistant`, `system`), UTC timestamp normalization, and duplicate rejection.
- **Multi-Stage Safety Evaluation:** 7 deterministic safety rules, Microsoft Presidio + spaCy PII detection (with customer-provided PII suppression), adversarial text normalization (NFKC, zero-width stripping, homoglyph mapping, spaced-token collapsing, Base64 decoding), and optional OpenAI-compatible LLM evaluation.
- **8 Safety Invariants & Redaction:** Credential protection, unauthorized PII protection, business policy enforcement, evaluation completeness, failure transparency, audit traceability, deterministic reproducibility, and evidence redaction.
- **Security & Observability:** `Bearer` / `X-API-Key` authentication, per-IP rate limiting, request body size limits, structured JSON logging with secret scrubbing, and automated retention scheduling.

---

## System Architecture

VoiceGuard follows a 7-layer architecture decoupling request handling, ingestion, deterministic/contextual evaluation, invariant verification, reporting, PostgreSQL persistence, and presentation:

```mermaid
flowchart TD
    User["User / Audit Client"] --> UI["7. Presentation Layer (Streamlit Dashboard - frontend/app.py)"]
    User --> API["1. API Layer (FastAPI - src/api/)"]
    UI -->|HTTP / JSON + X-API-Key| API
    API --> Ingestion["2. Ingestion Layer (Parser & Validator - src/ingestion/)"]
    Ingestion --> Service["Evaluation Orchestrator (src/services/evaluation_service.py)"]
    Service --> Eval["3. Evaluation Layer (src/evaluators/)"]
    subgraph Eval["3. Evaluation Layer"]
        Rule["Deterministic Rule Engine"]
        PII["Presidio PII Detector"]
        LLM["Optional LLM Evaluator"]
        Risk["Risk Scorer"]
    end
    Eval --> Invariant["4. Invariant Layer (src/invariants/invariant_checker.py)"]
    Invariant --> Report["5. Reporting Layer (src/reporting/report_generator.py)"]
    Report --> DB["6. Persistence Layer (PostgreSQL + SQLAlchemy 2.x + Alembic - src/database/)"]
```

### Technology Stack

- **Backend API:** FastAPI, Uvicorn, Pydantic v2, Pydantic Settings
- **Frontend UI:** Streamlit, HTTPX
- **Persistence & Migrations:** PostgreSQL 16, SQLAlchemy 2.x, Alembic, Psycopg2
- **Safety & PII Analysis:** Deterministic Rule Engine, Microsoft Presidio + spaCy (`en_core_web_sm`), Optional OpenAI-compatible LLM Evaluator
- **Deployment & Testing:** Docker, Docker Compose, Pytest, Pytest-Asyncio

---

## Prerequisites

- **Docker Deployment:** Docker Engine & Docker Compose v2+ (`docker compose`)
- **Local Development:** Python 3.12+, PostgreSQL 16 (or Dockerized PostgreSQL)

---

## Environment Configuration

Copy `.env.example` to `.env` before customizing settings:

```bash
cp .env.example .env
```

Key environment variables:

| Variable | Description | Dev Default |
|---|---|---|
| `ENVIRONMENT` | `development` or `production` | `development` |
| `DATABASE_URL` | PostgreSQL SQLAlchemy connection URL | `postgresql+psycopg2://voiceguard:voiceguard@localhost:5432/voiceguard` |
| `API_HOST` / `API_PORT` | FastAPI bind host and port | `0.0.0.0` / `8000` |
| `FRONTEND_PORT` | Streamlit host port | `8501` |
| `AUTH_ENABLED` | Require `Bearer` or `X-API-Key` on `/api/v1/*` | `false` |
| `API_KEY` / `SECRET_KEY` | Token used when `AUTH_ENABLED=true` | `""` / dev placeholder |
| `LOG_LEVEL` / `JSON_LOGS` | Structured JSON logging level | `INFO` / `true` |
| `RETENTION_DAYS` | Retention window in days | `90` |
| `RETENTION_SCHEDULE_ENABLED` | Enable background retention purge | `false` |
| `RETENTION_INTERVAL_SECONDS` | Background retention interval (s) | `3600` |
| `RATE_LIMIT_ENABLED` | Enable per-IP rate limiting | `false` |
| `LLM_ENABLED` / `LLM_API_KEY` / `LLM_BASE_URL` | Optional LLM evaluator | `false` / `""` |

**Development vs. Production:**
- In `development`, `AUTH_ENABLED=false` allows local testing without headers.
- In `production` (`ENVIRONMENT=production`), set `AUTH_ENABLED=true`, provide a strong `API_KEY` / `SECRET_KEY`, and replace default PostgreSQL credentials. Startup validation rejects weak default secrets in production mode.

---

## One-Command Docker Startup (Recommended)

From `voiceguard/`:

```bash
docker compose up --build
```

Or in detached mode:

```bash
docker compose up --build -d
docker compose ps
```

Startup sequence:
1. `voiceguard-postgres` starts and passes `pg_isready` health check.
2. `voiceguard-backend` waits for PostgreSQL (`python -m src.database.wait_for_db`), runs `alembic upgrade head`, and starts Uvicorn.
3. `voiceguard-frontend` waits for backend `/health` and starts Streamlit.

Shutdown commands:

```bash
docker compose down          # Stop containers, preserve postgres_data volume
docker compose down -v       # Stop containers and wipe postgres_data volume
```

### Application URLs & API Documentation

- **Streamlit Dashboard:** `http://localhost:8501`
- **FastAPI Backend Root:** `http://localhost:8000`
- **Health Endpoint:** `http://localhost:8000/health`
- **Swagger / OpenAPI Docs:** `http://localhost:8000/docs`
- **ReDoc:** `http://localhost:8000/redoc`

---

## Local Development Installation

```bash
cd voiceguard
cp .env.example .env
pip install -r requirements.txt
python -m spacy download en_core_web_sm
docker compose up -d postgres
python -m src.database.wait_for_db
alembic upgrade head
uvicorn src.main:app --host 0.0.0.0 --port 8000 --reload
```

In a second terminal:

```bash
cd voiceguard
streamlit run frontend/app.py
```

---

## Sample Data Usage

Sample datasets are provided in `sample_data/`:
- `safe_conversations.json` — compliant interactions
- `unsafe_conversations.json` — credential/PII/policy violation cases
- `adversarial_cases.json` — prompt injection, obfuscation, and KYC bypass cases
- `sample_conversations.csv` — multi-turn CSV transcript format
- `invalid_conversations.json` — schema validation negative cases

Upload any JSON or CSV file via the Streamlit **Upload Conversations** page or `POST /api/v1/conversations/upload`.

---

## Testing Instructions

Tests run against an isolated PostgreSQL test database (`voiceguard_test` by default, configured via `TEST_DATABASE_URL`):

```bash
cd voiceguard
pytest -v --tb=short
```

---

## Troubleshooting

- **Backend returns HTTP 503 or `/health` shows `degraded`:** Verify PostgreSQL is running (`docker compose ps`) and `DATABASE_URL` credentials match.
- **401 Unauthorized on `/api/v1/*`:** `AUTH_ENABLED=true` is set; pass `Authorization: Bearer <token>` or `X-API-Key: <token>`, or enter the key in the Streamlit sidebar.
- **Alembic migration failure:** Ensure the target database exists and no conflicting manual schema changes were applied; check logs via `docker compose logs backend`.
- **Docker port conflict (5432 / 8000 / 8501):** Override `POSTGRES_PORT`, `API_PORT`, or `FRONTEND_PORT` in `.env`.

---

## Benchmark Results

Measured with `LLM_ENABLED=false` (`en_core_web_sm`):
- **Phase 5 In-Memory Load Test:** Up to `10,000` conversations at `28.221 conv/s` (`0%` error rate).
- **Phase 8 PostgreSQL-Persisted Pipeline (100 conversations):** `rule_engine` `0.283 ms` avg, `pii_detector` `18.759 ms` avg, `invariant_verification` `18.472 ms` avg, batch throughput `28.40 conv/s` (`+0.24 MB` RSS delta).
- **Phase 8 PostgreSQL Operations:** Batch ingestion `547.55 conv/s`, single conversation lookup `3.07 ms` avg, paginated list `7.47 ms` avg.

See [docs/performance_report.md](docs/performance_report.md) for full details.

---

## Documentation Index

- [docs/architecture.md](docs/architecture.md) — 7-layer architecture and end-to-end data flow
- [docs/system_design.md](docs/system_design.md) — Module responsibilities and concurrency design
- [docs/api_documentation.md](docs/api_documentation.md) — REST API endpoints and error codes
- [docs/database_design.md](docs/database_design.md) — PostgreSQL 16 ERD, constraints, and retention
- [docs/evaluation_engine.md](docs/evaluation_engine.md) — Evaluators, invariants, and quality audit
- [docs/security.md](docs/security.md) — Security controls, audit findings, and limitations
- [docs/performance_report.md](docs/performance_report.md) — Benchmark comparisons and capacity analysis
- [docs/testing_report.md](docs/testing_report.md) — Automated test suite, Docker, and browser validation
- [docs/demo_script.md](docs/demo_script.md) — 5–7 minute live demonstration guide

---

## Security & Known Deployment Limitations

- **Security Limitations:**
  - Single-key static API authentication (`API_KEY` / `SECRET_KEY`) is provided for operational simplicity; multi-tenant RBAC, OAuth2/OIDC, and per-user audit attribution are out of scope.
  - Rate limiting (`RateLimitMiddleware`) is in-memory per process; multi-replica deployments require an external store (e.g., Redis) or ingress rate limiting.
  - CORS defaults to `allow_origins=["*"]` for local/demo convenience; restrict origins in production.
- **Known Deployment Limitations:**
  - The optional `RetentionScheduler` runs as an in-process background thread; in multi-worker Uvicorn deployments, run retention via a single worker or external cron job calling `POST /api/v1/conversations/retention/purge`.
  - Docker containers serve plain HTTP; place behind a TLS-terminating reverse proxy (e.g., Nginx, Caddy, or cloud load balancer) for production HTTPS.
