"""Evaluation and conversation ingestion API routes (implemented in Phase 2+)."""

from fastapi import APIRouter

router = APIRouter(prefix="/api/v1/conversations", tags=["Evaluations"])
