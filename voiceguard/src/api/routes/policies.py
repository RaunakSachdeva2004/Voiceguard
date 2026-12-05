"""Safety policy configuration API routes (implemented in Phase 3+)."""

from fastapi import APIRouter

router = APIRouter(prefix="/api/v1/policies", tags=["Policies"])
