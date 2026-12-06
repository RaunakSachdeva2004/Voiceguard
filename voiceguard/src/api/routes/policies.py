"""Safety policy configuration API routes (implemented in Phase 3+)."""

from fastapi import APIRouter, Depends

from src.api.security import require_api_auth

router = APIRouter(
    prefix="/api/v1/policies",
    tags=["Policies"],
    dependencies=[Depends(require_api_auth)],
)
