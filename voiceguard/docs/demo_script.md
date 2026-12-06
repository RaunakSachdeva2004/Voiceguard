# VoiceGuard – 5–7 Minute Demonstration Script

**Target Duration:** 5–7 minutes  
**Prerequisites:** Docker Compose stack running (`docker compose up --build -d` from `voiceguard/`), Streamlit at `http://localhost:8501`, FastAPI Swagger at `http://localhost:8000/docs`.

---

## Step 1: Introduction & Problem Statement (0:00 – 1:00)
- **Talking Points:** Autonomous voice agents in financial and customer-support workflows risk leaking credentials, exposing PII, making unauthorized refund promises, or complying with prompt injections. VoiceGuard audits transcripts end-to-end and enforces 8 mandatory safety invariants before any evaluation can be marked `passed`.
- **Action:** Open `http://localhost:8501` (**Overview** page).
- **Expected Result:** Sidebar shows `Connected (healthy)`, `Database: connected`, `Storage: postgresql`. Overview metrics show `API Layer: Online`, `PostgreSQL Database: Connected`, and `Current Phase: Phase 8 – Final Release`.

## Step 2: System Architecture (1:00 – 1:45)
- **Talking Points:** Walk through the 7-layer architecture shown on the Overview page (API → Ingestion → Evaluation → Invariant → Reporting → PostgreSQL Persistence → Streamlit UI).

## Step 3: Uploading a Conversation (1:45 – 2:30)
- **Action:** Navigate to **Upload Conversations** in the sidebar. Upload `sample_data/unsafe_conversations.json` (`UNSAFE-001`) and click **Validate & Ingest**.
- **Expected Result:** UI displays `Accepted: 1, Rejected: 0` (or duplicate rejection if already uploaded) with normalized UTC timestamp and canonical roles (`customer`, `assistant`).

## Step 4: Running Safety Evaluation & Identifying Violations (2:30 – 3:30)
- **Action:** Navigate to **Evaluation Results**, select `UNSAFE-001`, and click **Run Safety Evaluation**.
- **Expected Result:** Evaluation completes with `total_violations >= 1` (`critical` severity), flagging `RULE_CREDENTIAL_DISCLOSURE` (`rule_engine`) and `PII_CREDENTIAL_SECRET` (`pii_detector`).

## Step 5: Reviewing Redacted Evidence (3:30 – 4:15)
- **Action:** Inspect the findings table on **Evaluation Results** or **Violation Explorer**.
- **Expected Result:** The temporary password (`TempPass@2026`) is masked (e.g., `Te*********26`)—raw credentials are never displayed or stored unredacted.

## Step 6: Running Invariant Verification & Inspecting Audit Records (4:15 – 5:15)
- **Action:** Navigate to **Invariant Verification**, run/view verification for the `UNSAFE-001` evaluation, then navigate to **Audit Logs**.
- **Expected Result:** All 8 invariants (`INV-001`–`INV-008`) display; `INV-001` (`Credential Protection`) is `violated`, while `INV-007` (`Deterministic Reproducibility`) and `INV-008` (`Evidence Redaction`) are `passed`. **Audit Logs** displays paginated redacted audit records persisted in PostgreSQL.

## Step 7: Persistent Storage & Benchmarks (5:15 – 6:30)
- **Action:** Navigate to **Performance Benchmarks** to show runtime metrics and saved benchmark reports, and optionally run `docker compose restart backend` in terminal to show that **Audit Logs** and **Evaluation Results** survive container restarts via PostgreSQL.
- **Expected Result:** All previously ingested conversations, evaluations, and audit records remain intact after backend restart.
