# VoiceGuard – Security Audit & Controls

## 1. Implemented Security Controls

1. **API Authentication (`src/api/security.py`):**
   - All `/api/v1/*` routers (`conversations`, `evaluations`, `invariants`, `policies`, `analytics`) enforce `Depends(require_api_auth)`.
   - Supports `Authorization: Bearer <token>` and `X-API-Key: <token>` using constant-time `hmac.compare_digest()`.
   - Startup validation (`validate_startup_config()` in `src/config.py`) rejects `ENVIRONMENT=production` with `AUTH_ENABLED=true` if `SECRET_KEY` is still `dev-insecure-secret-key-change-in-production` or empty.
2. **Request Size & Rate Limiting (`src/api/middleware.py`):**
   - `RequestSizeLimitMiddleware` rejects payloads exceeding `MAX_REQUEST_BODY_MB` (HTTP `413`).
   - `RateLimitMiddleware` enforces sliding-window per-IP limits when `RATE_LIMIT_ENABLED=true` (HTTP `429` with `Retry-After`).
   - Ingestion enforces `MAX_UPLOAD_SIZE_MB` (10 MB default), `MAX_MESSAGES_PER_CONVERSATION` (500), and `MAX_MESSAGE_LENGTH` (10,000 chars).
3. **Structured Logging & Secret Scrubbing (`src/observability.py`):**
   - `SensitiveDataFilter` and `redact_log_text()` mask `Bearer` tokens, `X-API-Key` headers, `sk-*` keys, PostgreSQL passwords in connection URLs, and `password`/`secret_key`/`api_key` key-value pairs.
4. **Evidence Redaction (`src/invariants/redaction.py`):**
   - Finding evidence and audit references redact passwords, API keys, credit cards, emails, phone numbers, and Aadhaar numbers before persistence; `INV-008` verifies no unredacted sensitive tokens remain.
5. **SQL Injection & Database Safety (`src/database/`):**
   - All database queries use SQLAlchemy 2.x ORM or bound parameters (`text(...).bindparams(...)`).
   - No silent fallback to in-memory storage on database failure.
6. **Configuration & Repository Hygiene (`.gitignore`, `.env.example`):**
   - `.env` and `.env.local` are excluded in `.gitignore`.
   - `.env.example` contains only local development placeholders and empty `API_KEY=` / `LLM_API_KEY=`.
   - Repository scan of `src/` confirmed zero hardcoded production secrets and zero debug `print()` statements in application code.

## 2. Known Security Limitations

1. **Static Single-Key Authentication:** Supports a single configured `API_KEY`/`SECRET_KEY` rather than multi-tenant RBAC, OAuth2/OIDC, or per-user audit attribution.
2. **In-Memory Rate Limiting:** `RateLimitMiddleware` stores per-IP counters in process memory; multi-worker or multi-replica deployments require Redis or an API gateway.
3. **Permissive CORS Default:** `src/main.py` configures `allow_origins=["*"]` for local/demo convenience; restrict origins in production.
4. **Plain HTTP in Containers:** Docker Compose serves HTTP on ports `8000` and `8501`; terminate TLS at a reverse proxy in production.
5. **Container User & Dependency Pinning:** `Dockerfile` runs as default root user and uses `>=` bounds for `pydantic`, `alembic`, `psycopg2-binary`, `presidio-analyzer`, and `spacy`.
