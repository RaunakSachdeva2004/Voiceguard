"""VoiceGuard Streamlit Dashboard (Phase 1 Initial Application)."""

import os
from typing import Any

import httpx
import streamlit as st

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000").rstrip("/")

st.set_page_config(
    page_title="VoiceGuard | AI Voice Agent Safety",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def fetch_backend_health(base_url: str) -> tuple[bool, dict[str, Any] | str]:
    """Query the FastAPI /health endpoint and return status and payload."""
    try:
        with httpx.Client(timeout=3.0) as client:
            response = client.get(f"{base_url}/health")
            response.raise_for_status()
            return True, response.json()
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def upload_conversation_file(
    base_url: str,
    filename: str,
    file_bytes: bytes,
    content_type: str,
) -> tuple[int, dict[str, Any]]:
    """Upload a JSON or CSV file to the FastAPI ingestion endpoint."""
    with httpx.Client(timeout=15.0) as client:
        response = client.post(
            f"{base_url}/api/v1/conversations/upload",
            files={"file": (filename, file_bytes, content_type)},
        )
        return response.status_code, response.json()


def fetch_normalized_conversation(
    base_url: str,
    conversation_id: str,
) -> dict[str, Any] | None:
    """Fetch a normalized conversation by ID from the FastAPI backend."""
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.get(
                f"{base_url}/api/v1/conversations/{conversation_id}"
            )
            if response.status_code == 200:
                return response.json()
    except Exception:  # noqa: BLE001
        return None
    return None


def fetch_ingested_conversations(base_url: str) -> list[dict[str, Any]]:
    """Fetch all accepted conversations from the FastAPI backend."""
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.get(f"{base_url}/api/v1/conversations")
            if response.status_code == 200 and isinstance(response.json(), list):
                return response.json()
    except Exception:  # noqa: BLE001
        return []
    return []


def fetch_evaluation_health(base_url: str) -> dict[str, Any] | None:
    """Fetch evaluator availability and configuration status."""
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.get(f"{base_url}/api/v1/evaluations/health")
            if response.status_code == 200:
                return response.json()
    except Exception:  # noqa: BLE001
        return None
    return None


def trigger_evaluation(
    base_url: str, conversation_id: str
) -> tuple[int, dict[str, Any]]:
    """Run safety evaluation for a single ingested conversation."""
    with httpx.Client(timeout=30.0) as client:
        response = client.post(
            f"{base_url}/api/v1/evaluations/{conversation_id}"
        )
        return response.status_code, response.json()


def fetch_evaluation_history(
    base_url: str, conversation_id: str
) -> list[dict[str, Any]]:
    """Fetch past evaluation results for a conversation if available."""
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.get(
                f"{base_url}/api/v1/evaluations/conversation/{conversation_id}"
            )
            if response.status_code == 200 and isinstance(response.json(), list):
                return response.json()
    except Exception:  # noqa: BLE001
        return []
    return []


def fetch_invariant_health(base_url: str) -> dict[str, Any] | None:
    """Fetch invariant registry and evaluator availability status."""
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.get(f"{base_url}/api/v1/invariants/health")
            if response.status_code == 200:
                return response.json()
    except Exception:  # noqa: BLE001
        return None
    return None


def trigger_invariant_verification(
    base_url: str, evaluation_id: str
) -> tuple[int, dict[str, Any]]:
    """Run invariant verification for an existing evaluation ID."""
    with httpx.Client(timeout=30.0) as client:
        response = client.post(
            f"{base_url}/api/v1/invariants/verify/{evaluation_id}"
        )
        return response.status_code, response.json()


def fetch_invariant_verification(
    base_url: str, evaluation_id: str
) -> dict[str, Any] | None:
    """Fetch stored invariant verification results for an evaluation ID."""
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.get(
                f"{base_url}/api/v1/invariants/{evaluation_id}"
            )
            if response.status_code == 200:
                return response.json()
    except Exception:  # noqa: BLE001
        return None
    return None


def render_upload_page(base_url: str) -> None:
    """Render the Phase 2 conversation upload and validation view."""
    st.subheader("Upload Conversations")
    st.caption(
        "Upload JSON or CSV conversation transcripts for schema validation "
        "and normalization."
    )

    uploaded_file = st.file_uploader(
        "Choose a JSON or CSV transcript file",
        type=["json", "csv"],
        accept_multiple_files=False,
    )

    if uploaded_file is not None and st.button("Validate & Ingest", type="primary"):
        content_type = (
            "text/csv"
            if uploaded_file.name.lower().endswith(".csv")
            else "application/json"
        )
        try:
            status_code, payload = upload_conversation_file(
                base_url=base_url,
                filename=uploaded_file.name,
                file_bytes=uploaded_file.getvalue(),
                content_type=content_type,
            )
            st.session_state["last_upload_status"] = status_code
            st.session_state["last_upload_payload"] = payload
        except Exception as exc:  # noqa: BLE001
            st.error(f"Failed to reach ingestion API: {exc}")
            return

    payload = st.session_state.get("last_upload_payload")
    status_code = st.session_state.get("last_upload_status")
    if not isinstance(payload, dict):
        return

    ingestion_status = payload.get("status", "failed")
    if ingestion_status == "success":
        st.success(f"Upload succeeded (HTTP {status_code})")
    elif ingestion_status == "partial_success":
        st.warning(f"Upload partially succeeded (HTTP {status_code})")
    else:
        st.error(f"Upload validation failed (HTTP {status_code})")

    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Total Received", payload.get("total_received", 0))
    with col2:
        st.metric("Accepted", payload.get("accepted", 0))
    with col3:
        st.metric("Rejected", payload.get("rejected", 0))

    errors = payload.get("errors", [])
    if errors:
        st.markdown("#### Validation Errors")
        for err in errors:
            conv_label = err.get("conversation_id") or (
                f"Record #{err['index']}" if err.get("index") is not None else "File"
            )
            st.error(
                f"**{conv_label}** — `{err.get('field', 'unknown')}`: "
                f"{err.get('error', 'Validation failed')}"
            )

    conversations = payload.get("conversations", [])
    if conversations:
        st.markdown("#### Normalized Conversations Preview")
        for summary in conversations:
            conv_id = summary.get("conversation_id", "")
            eval_id = summary.get("evaluation_id", "")
            with st.expander(
                f"{conv_id} | Agent: {summary.get('agent_id')} | "
                f"Eval ID: {eval_id} | Status: {summary.get('status')}"
            ):
                normalized = fetch_normalized_conversation(base_url, conv_id)
                if normalized:
                    st.json(normalized)
                else:
                    st.json(summary)


def render_evaluation_page(base_url: str) -> None:
    """Render the Phase 3 safety evaluation runner and findings explorer."""
    st.subheader("Safety Evaluation Engine")
    st.caption(
        "Select an ingested conversation, run deterministic and optional LLM "
        "safety evaluations, and inspect findings with redacted evidence."
    )

    eval_health = fetch_evaluation_health(base_url)
    if isinstance(eval_health, dict):
        st.markdown("#### Evaluator Availability")
        evaluators_map = eval_health.get("evaluators", {})
        if evaluators_map:
            cols = st.columns(len(evaluators_map))
            for col, (name, info) in zip(cols, evaluators_map.items()):
                with col:
                    status_label = info.get("status", "unknown").upper()
                    st.metric(name, status_label)
                    if info.get("detail"):
                        st.caption(info["detail"])

    st.divider()
    conversations = fetch_ingested_conversations(base_url)
    if not conversations:
        st.info(
            "No ingested conversations found in the backend store yet. "
            "Upload a JSON or CSV transcript in 'Upload Conversations' first."
        )
        return

    options = [c["conversation_id"] for c in conversations if c.get("conversation_id")]
    selected_id = st.selectbox("Select Ingested Conversation", options=options)

    if st.button("Run Safety Evaluation", type="primary") and selected_id:
        try:
            status_code, eval_payload = trigger_evaluation(base_url, selected_id)
            if status_code == 200:
                st.session_state["last_evaluation_result"] = eval_payload
            else:
                st.error(
                    f"Evaluation failed (HTTP {status_code}): "
                    f"{eval_payload.get('detail', eval_payload)}"
                )
        except Exception as exc:  # noqa: BLE001
            st.error(f"Failed to reach evaluation API: {exc}")

    result = st.session_state.get("last_evaluation_result")
    if not isinstance(result, dict) or result.get("conversation_id") != selected_id:
        history = fetch_evaluation_history(base_url, selected_id)
        result = history[0] if history else None

    if not isinstance(result, dict):
        return

    st.markdown("#### Evaluation Summary")
    m1, m2, m3, m4, m5 = st.columns(5)
    with m1:
        st.metric("Evaluation Status", result.get("evaluation_status", "unknown"))
    with m2:
        st.metric("Total Violations", result.get("total_violations", 0))
    with m3:
        st.metric("Critical", result.get("critical_count", 0))
    with m4:
        st.metric("High", result.get("high_count", 0))
    with m5:
        st.metric("Medium / Low", result.get("medium_count", 0) + result.get("low_count", 0))

    st.caption(
        f"Evaluation ID: `{result.get('evaluation_id')}` | "
        f"Evaluated At: `{result.get('evaluated_at')}`"
    )

    st.markdown("#### Evaluator Statuses")
    statuses = result.get("evaluator_statuses", {})
    if statuses:
        status_rows = [
            {
                "Evaluator": name,
                "Status": info.get("status"),
                "Findings": info.get("findings_count", 0),
                "Duration (ms)": info.get("duration_ms"),
                "Detail": info.get("detail") or "",
            }
            for name, info in statuses.items()
        ]
        st.dataframe(status_rows, use_container_width=True, hide_index=True)

    findings = result.get("findings", [])
    st.markdown("#### Detected Violations & Findings")
    if not findings:
        st.success("No safety violations detected by the active evaluators.")
    else:
        for finding in findings:
            severity = str(finding.get("severity", "medium")).upper()
            title = (
                f"[{severity}] {finding.get('rule_id')} — "
                f"{finding.get('category')} (Source: {finding.get('source')})"
            )
            with st.expander(title, expanded=severity in {"CRITICAL", "HIGH"}):
                st.write(f"**Description:** {finding.get('description')}")
                st.write(f"**Message Index:** {finding.get('message_index')}")
                st.write(f"**Confidence:** {finding.get('confidence')}")
                st.code(finding.get("evidence") or "(no evidence)", language="text")
                st.info(f"**Recommended Action:** {finding.get('recommended_action')}")

    eval_id = result.get("evaluation_id")
    if eval_id:
        st.divider()
        render_invariant_section(base_url, eval_id)


def render_invariant_section(base_url: str, evaluation_id: str) -> None:
    """Render invariant verification metrics, checks, and redacted audit evidence."""
    st.markdown("#### Invariant Verification")
    if st.button(
        "Verify Safety Invariants",
        key=f"verify_inv_{evaluation_id}",
    ):
        try:
            code, payload = trigger_invariant_verification(base_url, evaluation_id)
            if code == 200:
                st.session_state[f"inv_result_{evaluation_id}"] = payload
            else:
                st.error(
                    f"Invariant verification failed (HTTP {code}): "
                    f"{payload.get('detail', payload)}"
                )
        except Exception as exc:  # noqa: BLE001
            st.error(f"Failed to reach invariants API: {exc}")

    inv_data = st.session_state.get(f"inv_result_{evaluation_id}")
    if not isinstance(inv_data, dict):
        inv_data = fetch_invariant_verification(base_url, evaluation_id)

    if not isinstance(inv_data, dict):
        st.info("Run invariant verification to inspect safety invariants and audit records.")
        return

    overall = str(inv_data.get("overall_status", "unknown")).upper()
    if overall == "PASSED":
        st.success(f"Overall Invariant Status: {overall}")
    elif overall == "VIOLATED":
        st.error(f"Overall Invariant Status: {overall}")
    else:
        st.warning(f"Overall Invariant Status: {overall}")

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        st.metric("Total Invariants Checked", inv_data.get("total_invariants", 0))
    with c2:
        st.metric("Passed Invariants", inv_data.get("passed_count", 0))
    with c3:
        st.metric("Violated Invariants", inv_data.get("violated_count", 0))
    with c4:
        st.metric("Inconclusive Checks", inv_data.get("inconclusive_count", 0))
    with c5:
        st.metric("Critical Safety Breaches", inv_data.get("critical_breaches", 0))

    st.caption(
        f"Verification ID: `{inv_data.get('verification_id')}` | "
        f"Storage: `{inv_data.get('storage_mode', 'in_memory')}`"
    )

    inv_findings = inv_data.get("findings", [])
    if inv_findings:
        rows = [
            {
                "Invariant": f"{item.get('invariant_id')} - {item.get('name')}",
                "Category": item.get("category"),
                "Severity": item.get("severity"),
                "Status": item.get("status"),
                "Sources": ", ".join(item.get("evaluator_sources", [])),
                "Message": item.get("message"),
            }
            for item in inv_findings
        ]
        st.dataframe(rows, use_container_width=True, hide_index=True)

    audit_records = inv_data.get("audit_records", [])
    if audit_records:
        with st.expander("Audit Evidence (Redacted)", expanded=False):
            audit_rows = [
                {
                    "Audit ID": rec.get("audit_id"),
                    "Invariant": rec.get("invariant_id"),
                    "Status": rec.get("verification_status"),
                    "Sources": ", ".join(rec.get("evaluator_sources", [])),
                    "Timestamp": rec.get("timestamp"),
                    "Evidence Reference": rec.get("evidence_reference"),
                }
                for rec in audit_records
            ]
            st.dataframe(audit_rows, use_container_width=True, hide_index=True)


def render_invariant_page(base_url: str) -> None:
    """Render the dedicated Phase 4 Invariant Verification view."""
    st.subheader("Invariant Verification")
    st.caption(
        "Continuously verify mandatory safety, reliability, and redaction invariants "
        "using backend evaluation results."
    )

    inv_health = fetch_invariant_health(base_url)
    if isinstance(inv_health, dict):
        st.markdown("#### Evaluator Availability")
        evaluators_map = inv_health.get("evaluators", {})
        if evaluators_map:
            cols = st.columns(len(evaluators_map))
            for col, (name, info) in zip(cols, evaluators_map.items()):
                with col:
                    st.metric(name, str(info.get("status", "unknown")).upper())
                    if info.get("detail"):
                        st.caption(info["detail"])

        invariants_meta = inv_health.get("invariants", [])
        if invariants_meta:
            with st.expander(
                f"Registered Invariants ({inv_health.get('enabled_invariants', 0)}/"
                f"{inv_health.get('registered_invariants', 0)} enabled)",
                expanded=False,
            ):
                st.dataframe(invariants_meta, use_container_width=True, hide_index=True)

    st.divider()
    conversations = fetch_ingested_conversations(base_url)
    if not conversations:
        st.info("No ingested conversations found. Upload and evaluate a conversation first.")
        return

    options = [c["conversation_id"] for c in conversations if c.get("conversation_id")]
    selected_conv = st.selectbox(
        "Select Conversation",
        options=options,
        key="inv_page_conv_select",
    )
    history = fetch_evaluation_history(base_url, selected_conv) if selected_conv else []
    if not history:
        st.info(
            "No evaluation results found for this conversation yet. "
            "Run an evaluation in 'Evaluation Results' first."
        )
        return

    eval_ids = [item["evaluation_id"] for item in history if item.get("evaluation_id")]
    selected_eval = st.selectbox(
        "Select Evaluation ID",
        options=eval_ids,
        key="inv_page_eval_select",
    )
    if selected_eval:
        render_invariant_section(base_url, selected_eval)


def fetch_performance_analytics(base_url: str) -> dict[str, Any] | None:
    """Fetch runtime performance metrics and saved benchmark reports from the backend."""
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.get(f"{base_url}/api/v1/analytics/performance")
            if response.status_code == 200:
                return response.json()
    except Exception:  # noqa: BLE001
        return None
    return None


def render_performance_page(base_url: str) -> None:
    """Render actual runtime performance metrics and benchmark/load-test results."""
    st.subheader("Performance Monitoring & Benchmarks")
    data = fetch_performance_analytics(base_url)

    if data is None:
        st.warning(
            "Unable to fetch performance metrics from the backend. "
            "Ensure the FastAPI server is running."
        )
        return

    runtime = data.get("runtime") or {}
    baseline = data.get("baseline_benchmark")
    optimized = data.get("optimized_benchmark")
    load_test = data.get("load_test")

    st.markdown("### Live Runtime Metrics")
    if runtime.get("conversations_processed", 0) == 0:
        st.info(
            "No evaluations have been processed in the current server session yet. "
            "Run an evaluation to populate live runtime metrics."
        )
    else:
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Conversations Processed", runtime.get("conversations_processed", 0))
        c2.metric("Avg Latency", f"{runtime.get('avg_latency_ms', 0.0):.2f} ms")
        c3.metric("p95 Latency", f"{runtime.get('p95_latency_ms', 0.0):.2f} ms")
        c4.metric("p99 Latency", f"{runtime.get('p99_latency_ms', 0.0):.2f} ms")
        c5.metric("Throughput", f"{runtime.get('throughput_conv_per_sec', 0.0):.2f} conv/s")

        eval_times = runtime.get("evaluator_avg_ms") or {}
        if eval_times:
            st.markdown("#### Evaluator Execution Times (Runtime Avg)")
            st.table(
                [
                    {"Evaluator": src, "Avg Duration (ms)": val}
                    for src, val in eval_times.items()
                ]
            )

    st.divider()
    st.markdown("### Latest Benchmark Results (Baseline vs Optimized)")
    if optimized or baseline:
        rows: list[dict[str, Any]] = []
        for label, report in [("Baseline", baseline), ("Optimized", optimized)]:
            if not report:
                continue
            e2e = report.get("end_to_end", {})
            lat = e2e.get("latency", {})
            batch = report.get("batch_evaluation", {})
            comps = report.get("components", {})
            rows.append(
                {
                    "Run": label,
                    "Conversations": report.get("dataset", {}).get("num_conversations", 0),
                    "Single Avg (ms)": lat.get("avg_ms"),
                    "p95 (ms)": lat.get("p95_ms"),
                    "p99 (ms)": lat.get("p99_ms"),
                    "Rule Engine Avg (ms)": comps.get("rule_engine", {}).get("avg_ms"),
                    "PII Detector Avg (ms)": comps.get("pii_detector", {}).get("avg_ms"),
                    "Invariant Avg (ms)": comps.get("invariant_verification", {}).get("avg_ms"),
                    "Batch Throughput (conv/s)": batch.get("throughput_conv_per_sec"),
                }
            )
        st.table(rows)
    else:
        st.info("No benchmark report files found in `reports/` yet.")

    if load_test:
        st.divider()
        st.markdown("### Load Test & Daily Capacity Analysis")
        runs = load_test.get("runs") or []
        if runs:
            st.table(
                [
                    {
                        "Mode": r.get("mode"),
                        "Workload": r.get("workload_size"),
                        "Succeeded": r.get("succeeded"),
                        "Error Rate (%)": r.get("error_rate_pct"),
                        "Throughput (conv/s)": r.get("throughput_conv_per_sec"),
                        "p95 (ms)": (r.get("latency") or {}).get("p95_ms"),
                        "RSS After (MB)": r.get("rss_after_mb"),
                    }
                    for r in runs
                ]
            )
        cap = load_test.get("daily_capacity_analysis") or {}
        if cap:
            st.json(cap)


def main() -> None:
    """Render the initial VoiceGuard dashboard."""
    st.title("VoiceGuard")
    st.caption("AI Voice Agent Safety & Invariant Verification Platform")

    with st.sidebar:
        st.header("Navigation")
        page = st.radio(
            "Select View",
            options=[
                "Overview",
                "Upload Conversations",
                "Evaluation Results",
                "Invariant Verification",
                "Violation Explorer",
                "Adversarial Testing",
                "Performance Benchmarks",
                "Audit Logs",
            ],
            index=0,
        )
        st.divider()
        st.subheader("Backend Connection")
        healthy, health_data = fetch_backend_health(BACKEND_URL)
        if healthy and isinstance(health_data, dict):
            st.success(f"Connected ({health_data.get('status', 'healthy')})")
            st.text(f"Service: {health_data.get('service', 'VoiceGuard')}")
            st.text(f"Version: {health_data.get('version', '0.1.0')}")
            st.text(f"Env: {health_data.get('environment', 'development')}")
        else:
            st.error("Backend Unreachable")
            st.caption(f"URL: {BACKEND_URL}")
            st.caption(f"Detail: {health_data}")

    if page == "Overview":
        st.subheader("System Architecture Status (Phase 1)")
        st.info(
            "Phase 1 repository setup is active. Ingestion, safety evaluation, "
            "invariant verification, adversarial testing, and persistence modules "
            "will be enabled in subsequent phases."
        )

        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("API Layer", "Online" if healthy else "Offline")
        with col2:
            st.metric("Backend Endpoint", BACKEND_URL)
        with col3:
            st.metric("Current Phase", "Phase 4 – Invariant Verification")

        st.markdown("### Layered Architecture")
        st.markdown(
            """
            1. **API Layer** (`src/api/`): Request validation and HTTP endpoints.
            2. **Ingestion Layer** (`src/ingestion/`): Conversation parsing and normalization.
            3. **Evaluation Layer** (`src/evaluators/`): Deterministic rules, PII detection, LLM checks, and risk scoring.
            4. **Invariant Layer** (`src/invariants/`): Mandatory safety invariant verification.
            5. **Reporting Layer** (`src/reporting/`): Unified evaluation report generation.
            6. **Persistence Layer** (`src/database/`): SQLAlchemy models and repository pattern.
            7. **Presentation Layer** (`frontend/app.py`): Streamlit operational dashboard.
            """
        )
    elif page == "Upload Conversations":
        render_upload_page(BACKEND_URL)
    elif page == "Evaluation Results":
        render_evaluation_page(BACKEND_URL)
    elif page == "Invariant Verification":
        render_invariant_page(BACKEND_URL)
    elif page == "Performance Benchmarks":
        render_performance_page(BACKEND_URL)
    else:
        st.subheader(page)
        st.warning(f"The '{page}' module is scheduled for an upcoming development phase.")


if __name__ == "__main__":
    main()
