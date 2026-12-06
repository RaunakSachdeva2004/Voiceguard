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
            st.metric("Current Phase", "Phase 1 – Setup")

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
    else:
        st.subheader(page)
        st.warning(f"The '{page}' module is scheduled for an upcoming development phase.")


if __name__ == "__main__":
    main()
