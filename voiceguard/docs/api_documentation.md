# VoiceGuard – API Documentation

Interactive OpenAPI documentation is available at `http://localhost:8000/docs` (Swagger UI) and `http://localhost:8000/redoc` (ReDoc).

## 1. Authentication & Security Headers

When `AUTH_ENABLED=true`, all `/api/v1/*` endpoints require either:
- `Authorization: Bearer <API_KEY>`
- `X-API-Key: <API_KEY>`

`GET /` and `GET /health` remain unauthenticated for container and load-balancer health probes. Every response includes an `X-Request-ID` correlation header.

## 2. Endpoints Reference

### Root & Health
| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Service metadata (`service`, `version`, `docs`, `health`). |
| `GET` | `/health` | Live PostgreSQL connectivity check, runtime metrics, and `RetentionScheduler` status. |

### Conversations (`/api/v1/conversations`)
| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/conversations/upload` | Multipart JSON or CSV transcript upload (`file`). |
| `POST` | `/api/v1/conversations` | Ingest a single JSON conversation object. |
| `POST` | `/api/v1/conversations/batch` | Ingest a JSON array of conversations with per-record validation. |
| `GET` | `/api/v1/conversations` | Paginated conversation list (`page`, `page_size`). |
| `POST` | `/api/v1/conversations/retention/purge` | Purge conversations older than `retention_days` (query param or configured default). |
| `GET` | `/api/v1/conversations/{conversation_id}` | Retrieve a single normalized conversation. |
| `DELETE` | `/api/v1/conversations/{conversation_id}` | Delete a conversation and cascade-delete its evaluations and audits. |

### Evaluations (`/api/v1/evaluations`)
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/evaluations/health` | Evaluator availability (`rule_engine`, `pii_detector`, `llm_evaluator`). |
| `GET` | `/api/v1/evaluations/findings` | Paginated safety findings (`page`, `page_size`, optional `severity`, `category`, `source`). |
| `GET` | `/api/v1/evaluations/conversation/{conversation_id}` | Paginated evaluation history for a conversation. |
| `POST` | `/api/v1/evaluations/{conversation_id}` | Run safety evaluation + invariant verification for a conversation. |
| `GET` | `/api/v1/evaluations/{evaluation_id}` | Retrieve a persisted `EvaluationResult` by ID. |
| `POST` | `/api/v1/evaluations/batch` | Evaluate a list of `conversation_id`s concurrently. |
| `GET` | `/api/v1/evaluations` | Paginated list of all evaluations. |

### Invariants (`/api/v1/invariants`)
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/invariants/health` | Invariant registry and deterministic evaluator status. |
| `GET` | `/api/v1/invariants/audits` | Paginated redacted audit records (`page`, `page_size`, optional `conversation_id`). |
| `POST` | `/api/v1/invariants/verify/{evaluation_id}` | Verify all 8 invariants for an existing evaluation ID. |
| `GET` | `/api/v1/invariants/{evaluation_id}` | Retrieve stored invariant verification results for an evaluation. |

### Policies & Analytics
| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/policies/rules` | List deterministic rules and invariant definitions. |
| `GET` | `/api/v1/analytics/performance` | Runtime evaluation throughput, latency, and saved benchmark reports. |

## 3. Common Error Responses

- `400 Bad Request`: Malformed JSON/CSV, invalid headers, or invalid `Content-Length`.
- `401 Unauthorized`: Missing or invalid API key when `AUTH_ENABLED=true`.
- `404 Not Found`: Unknown `conversation_id` or `evaluation_id`.
- `413 Content Too Large`: Upload exceeds `MAX_UPLOAD_SIZE_MB` or request exceeds `MAX_REQUEST_BODY_MB`.
- `422 Unprocessable Entity`: All records in an upload/batch failed schema validation.
- `429 Too Many Requests`: Per-IP rate limit exceeded (`RATE_LIMIT_ENABLED=true`), includes `Retry-After`.
- `503 Service Unavailable`: PostgreSQL unavailable or transaction failure.
