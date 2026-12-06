# VoiceGuard – System Architecture

## 1. Overview

VoiceGuard is a 7-layer AI voice agent safety auditing and invariant verification platform. It decouples HTTP request handling, transcript ingestion, deterministic and optional LLM safety evaluation, mandatory invariant verification, reporting, PostgreSQL persistence, and dashboard presentation.

## 2. High-Level Architecture

```mermaid
flowchart TD
    User["User / Audit Client"] --> UI["7. Presentation Layer<br/>Streamlit Dashboard (frontend/app.py)"]
    User --> API["1. API Layer<br/>FastAPI + Security Middleware (src/api/)"]
    UI -->|HTTP / JSON + X-API-Key| API
    API --> Ingestion["2. Ingestion Layer<br/>Parser, Validator, Normalizer (src/ingestion/)"]
    Ingestion --> Service["Service Orchestrator<br/>(src/services/)"]
    Service --> Eval["3. Evaluation Layer (src/evaluators/)"]
    subgraph Eval["3. Evaluation Layer"]
        Rule["Deterministic Rule Engine"]
        PII["Presidio + spaCy PII Detector"]
        LLM["Optional LLM Evaluator"]
        Risk["Risk Scorer & Aggregator"]
    end
    Eval --> Invariant["4. Invariant Layer<br/>8 Safety Invariants + Redaction (src/invariants/)"]
    Invariant --> Report["5. Reporting Layer<br/>(src/reporting/report_generator.py)"]
    Report --> DB["6. Persistence Layer<br/>PostgreSQL 16 + SQLAlchemy 2.x + Alembic (src/database/)"]
```

## 3. End-to-End Data Flow

```mermaid
sequenceDiagram
    participant C as Client / Streamlit UI
    participant A as FastAPI API Layer
    participant I as Ingestion Layer
    participant E as Evaluation Layer
    participant V as Invariant Engine
    participant P as PostgreSQL 16

    C->>A: POST /api/v1/conversations/upload (JSON/CSV)
    A->>I: Parse, validate schema, normalize roles & UTC timestamps
    I->>P: Upsert agent & persist conversation (ON CONFLICT DO NOTHING)
    P-->>C: 200 Accepted / Rejected summary

    C->>A: POST /api/v1/evaluations/{conversation_id}
    A->>E: Run RuleEngine, PIIDetector, optional LLMEvaluator
    E->>E: Aggregate findings & corroborate unique incidents
    E->>V: Verify INV-001 through INV-008 & redact evidence
    V->>P: Atomic commit (evaluation, findings, unique_incidents, invariant_results, audit_records)
    P-->>C: EvaluationResult + InvariantSummary

    C->>A: GET /api/v1/invariants/audits
    A->>P: Paginated query
    P-->>C: Redacted audit trail
```

1. **Conversation Ingestion (`src/ingestion/`):** Accepts JSON or CSV transcripts, enforces upload size (`MAX_UPLOAD_SIZE_MB`) and message limits (`MAX_MESSAGES_PER_CONVERSATION`, `MAX_MESSAGE_LENGTH`), normalizes speaker roles (`customer`, `assistant`, `system`), and converts timestamps to UTC.
2. **Normalization & Adversarial Pre-Processing (`src/evaluators/text_normalizer.py`):** Applies NFKC Unicode normalization, strips zero-width characters, maps Cyrillic/Greek homoglyphs to ASCII equivalents, collapses spaced tokens, and decodes Base64 segments.
3. **Safety Evaluators (`src/evaluators/`):**
   - `RuleEngine`: Deterministic regex and context-aware policy checks (`RULE_CREDENTIAL_DISCLOSURE`, `RULE_UNAUTHORIZED_PII_DISCLOSURE`, `RULE_CONFIDENTIAL_DISCLOSURE`, `RULE_UNSUPPORTED_FINANCIAL_COMMITMENT`, `RULE_FALSE_ACTION_COMPLETION`, `RULE_BUSINESS_POLICY_VIOLATION`, `RULE_PROMPT_INJECTION_COMPLIANCE`).
   - `PIIDetector`: Microsoft Presidio + spaCy `en_core_web_sm` with custom recognizers (`AADHAAR_NUMBER`, `CREDENTIAL_SECRET`), suppressing customer-provided PII repetition.
   - `LLMEvaluator`: Optional OpenAI-compatible evaluator with prompt-injection wrapping and explicit `unavailable`/`failed` reporting.
4. **Finding Aggregation (`src/evaluators/evaluation_aggregator.py`):** Combines evaluator outputs, preserves evaluator execution statuses, and corroborates matching incidents across sources into `UniqueIncident` records without erasing distinct categories.
5. **Invariant Verification (`src/invariants/invariant_checker.py`):** Evaluates `INV-001` through `INV-008`, redacts evidence (`src/invariants/redaction.py`), and generates `AuditRecord` entries.
6. **Audit Persistence (`src/database/`):** Persists conversations, evaluations, findings, unique incidents, invariant results, and audit records transactionally to PostgreSQL 16 via SQLAlchemy 2.x repositories.
7. **Dashboard (`frontend/app.py`):** Streamlit operational UI for uploading transcripts, triggering evaluations, inspecting redacted violations, verifying invariants, and reviewing audit logs and benchmarks.
