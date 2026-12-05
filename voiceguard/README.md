# VoiceGuard

**AI Voice Agent Safety & Invariant Verification Platform**  
*Yubi Engineering Campus Challenge – Problem Statement 4*

VoiceGuard is a modular validation framework designed to continuously audit autonomous voice agent conversations against safety policies, sensitive information leakage, and mandatory system invariants.

---

## System Architecture

VoiceGuard follows a strict 7-layer architecture to decouple request handling, ingestion, deterministic/contextual evaluation, invariant verification, reporting, persistence, and presentation:

```mermaid
flowchart TD
    User["User / Audit Client"] --> UI["7. Presentation Layer (Streamlit Dashboard - frontend/app.py)"]
    User --> API["1. API Layer (FastAPI - src/api/routes/)"]
    UI -->|HTTP / JSON| API
    API --> Ingestion["2. Ingestion Layer (Parser & Validator - src/ingestion/)"]
    Ingestion --> Service["Evaluation Orchestrator (src/services/evaluation_service.py)"]
    Service --> Eval["3. Evaluation Layer (src/evaluators/)"]
    subgraph Eval["3. Evaluation Layer"]
        Rule["Deterministic Rule Engine"]
        PII["PII Detector"]
        LLM["Optional LLM Evaluator"]
        Risk["Risk Scorer"]
    end
    Eval --> Invariant["4. Invariant Layer (src/invariants/invariant_checker.py)"]
    Invariant --> Report["5. Reporting Layer (src/reporting/report_generator.py)"]
    Report --> DB["6. Persistence Layer (SQLAlchemy Repository - src/database/)"]
```

### Layer Responsibilities

1. **API Layer (`src/api/`)**: FastAPI routes for health checks, conversation ingestion, evaluation, policy inspection, and analytics.
2. **Ingestion Layer (`src/ingestion/`)**: Parses JSON/CSV uploads, normalizes message roles, enforces size/length limits, and validates schemas with Pydantic.
3. **Evaluation Layer (`src/evaluators/`)**: Executes deterministic policy rules, PII detection, optional OpenAI-compatible contextual LLM evaluation, and severity-weighted risk scoring.
4. **Invariant Layer (`src/invariants/`)**: Verifies mandatory safety invariants (credential protection, PII protection, policy enforcement, audit completeness, failure transparency, reproducibility).
5. **Reporting Layer (`src/reporting/`)**: Aggregates findings across detectors without double-counting and preserves finding provenance.
6. **Persistence Layer (`src/database/`)**: SQLAlchemy ORM models and repository abstraction over SQLite (swappable to PostgreSQL).
7. **Presentation Layer (`frontend/app.py`)**: Streamlit dark-themed operational dashboard backed by live API data.

---

## Quick Start (Local)

### 1. Environment Setup

```bash
cd voiceguard
cp .env.example .env
pip install -r requirements.txt
```

### 2. Run Backend (FastAPI)

```bash
uvicorn src.main:app --host 0.0.0.0 --port 8000 --reload
```

Verify health check:
- `GET http://localhost:8000/health`
- Swagger UI: `http://localhost:8000/docs`

### 3. Run Frontend (Streamlit)

In a separate terminal:

```bash
cd voiceguard
streamlit run frontend/app.py
```

### 4. Run Tests

```bash
cd voiceguard
pytest -v
```

---

## One-Command Docker Execution

```bash
cd voiceguard
docker compose up --build
```

- FastAPI Backend: `http://localhost:8000`
- Streamlit Dashboard: `http://localhost:8501`
