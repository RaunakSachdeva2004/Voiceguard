# VoiceGuard – Database Design

## 1. Overview

VoiceGuard uses **PostgreSQL 16** with **SQLAlchemy 2.x** ORM models (`src/database/models.py`) and **Alembic** schema migrations (`alembic/versions/0001_initial_schema.py`).

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    AGENTS ||--o{ CONVERSATIONS : "registers"
    CONVERSATIONS ||--o{ EVALUATIONS : "evaluated_by"
    EVALUATIONS ||--o{ FINDINGS : "contains"
    EVALUATIONS ||--o{ UNIQUE_INCIDENTS : "corroborates"
    EVALUATIONS ||--o{ INVARIANT_RESULTS : "verifies"
    EVALUATIONS ||--o{ AUDIT_RECORDS : "audits"

    AGENTS {
        uuid id PK
        string agent_id UK
        string name
        text description
        jsonb configuration
        timestamptz created_at
        timestamptz updated_at
    }
    CONVERSATIONS {
        uuid id PK
        string conversation_id UK
        string agent_id FK
        timestamptz timestamp
        jsonb raw_data
        jsonb normalized_data
        timestamptz created_at
        timestamptz updated_at
    }
    EVALUATIONS {
        uuid id PK
        string evaluation_id UK
        string conversation_id FK
        string evaluation_status
        int total_violations
        int critical_count
        int high_count
        int medium_count
        int low_count
        int informational_count
        int raw_finding_count
        int unique_incident_count
        jsonb evaluator_statuses
        timestamptz evaluated_at
        timestamptz created_at
    }
    FINDINGS {
        uuid id PK
        string finding_id UK
        string evaluation_id FK
        string rule_id
        string category
        string severity
        string source
        float confidence
        text description
        text evidence
        int message_index
        text recommended_action
        timestamptz created_at
    }
    UNIQUE_INCIDENTS {
        uuid id PK
        string incident_id UK
        string evaluation_id FK
        string category
        string severity
        text evidence_reference
        jsonb corroborating_sources
        timestamptz created_at
    }
    INVARIANT_RESULTS {
        uuid id PK
        string evaluation_id FK
        string invariant_id
        string verification_status
        text evidence_reference
        jsonb details
        timestamptz verified_at
    }
    AUDIT_RECORDS {
        uuid id PK
        string audit_id UK
        string evaluation_id FK
        string conversation_id
        string invariant_id
        string verification_status
        jsonb evaluator_sources
        text evidence_reference
        timestamptz timestamp
    }
```

## 3. Key Constraints, Indexes & Retention

- **Referential Integrity & Cascades:**
  - `conversations.agent_id` → `agents.agent_id` (`ON DELETE RESTRICT`).
  - `evaluations.conversation_id` → `conversations.conversation_id` (`ON DELETE CASCADE`).
  - `findings`, `unique_incidents`, `invariant_results`, and `audit_records` → `evaluations.evaluation_id` (`ON DELETE CASCADE`).
  - `invariant_results` enforces a unique constraint `uq_invariant_results_eval_inv` on `(evaluation_id, invariant_id)`.
- **Composite Indexes:**
  - `ix_conversations_agent_timestamp` on `conversations(agent_id, timestamp)`.
  - `ix_evaluations_conv_evaluated_at` on `evaluations(conversation_id, evaluated_at)`.
- **Storage Optimization (`STORE_RAW_PAYLOAD=false`):** By default, `conversations.raw_data` is stored as `NULL` to avoid duplicating large transcripts alongside `normalized_data`.
- **Retention Policy:** Deleting expired conversations (manually via `DELETE /api/v1/conversations/{id}` or `POST /api/v1/conversations/retention/purge`, or automatically via `RetentionScheduler`) cascades cleanly to all child evaluations, findings, unique incidents, invariant results, and audit records.
