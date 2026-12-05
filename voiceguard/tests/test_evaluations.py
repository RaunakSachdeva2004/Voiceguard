"""API health, metadata, and evaluation integration tests."""

from fastapi.testclient import TestClient

from src.config import Settings
from src.main import app


client = TestClient(app)


def test_health_endpoint_returns_healthy() -> None:
    """Verify /health returns 200 and expected structured fields."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "VoiceGuard"
    assert "version" in data
    assert "environment" in data
    assert "timestamp" in data


def test_root_endpoint_returns_service_metadata() -> None:
    """Verify root endpoint exposes service info and links."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["service"] == "VoiceGuard"
    assert data["health"] == "/health"
    assert data["docs"] == "/docs"


def test_settings_defaults() -> None:
    """Verify default configuration values load safely without hardcoded secrets."""
    settings = Settings()
    assert settings.app_name == "VoiceGuard"
    assert settings.llm_api_key == ""
    assert settings.max_upload_size_mb >= 1
