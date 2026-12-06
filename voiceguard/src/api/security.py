"""API authentication and authorization dependencies."""

from __future__ import annotations

import hmac
import logging

from fastapi import Depends, HTTPException, Request, status

from src.config import Settings, get_settings

logger = logging.getLogger(__name__)


def _extract_token(request: Request) -> str | None:
    """Extract bearer token or X-API-Key header from incoming request."""
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token

    api_key_header = request.headers.get("X-API-Key", "").strip()
    if api_key_header:
        return api_key_header

    return None


def require_api_auth(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> None:
    """Enforce bearer-token or API-key authentication when AUTH_ENABLED is true."""
    if not settings.auth_enabled:
        return

    expected_token = settings.api_key.strip() or settings.secret_key.strip()
    if not expected_token:
        logger.error("AUTH_ENABLED=true but no API_KEY or SECRET_KEY is configured")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication is enabled on the server but no key is configured.",
        )

    provided_token = _extract_token(request)
    if not provided_token or not hmac.compare_digest(provided_token, expected_token):
        logger.warning(
            "Unauthorized API request rejected",
            extra={"method": request.method, "path": request.url.path, "status_code": 401},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )
