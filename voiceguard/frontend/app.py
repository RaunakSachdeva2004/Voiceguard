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
    else:
        st.subheader(page)
        st.warning(f"The '{page}' module is scheduled for an upcoming development phase.")


if __name__ == "__main__":
    main()
