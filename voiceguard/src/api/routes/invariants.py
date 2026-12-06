"""Invariant verification API routes."""

from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException

from src.api.routes.conversations import get_ingestion_service
from src.api.routes.evaluations import get_evaluation_service
from src.schemas.invariant import (
    InvariantHealthResponse,
    InvariantVerificationResult,
)
from src.services.evaluation_service import ConversationNotFoundError
from src.services.invariant_service import (
    EvaluationNotFoundError,
    InvariantService,
)

router = APIRouter(prefix="/api/v1/invariants", tags=["Invariants"])


@lru_cache(maxsize=1)
def get_invariant_service() -> InvariantService:
    """Return shared InvariantService instance."""
    return InvariantService(
        evaluation_service=get_evaluation_service(),
        ingestion_service=get_ingestion_service(),
    )


@router.get(
    "/health",
    response_model=InvariantHealthResponse,
    summary="Check invariant registry and evaluator readiness",
)
def get_invariants_health(
    service: InvariantService = Depends(get_invariant_service),
) -> InvariantHealthResponse:
    """Return registered invariant metadata and evaluator availability."""
    return service.get_health()


@router.post(
    "/verify/{evaluation_id}",
    response_model=InvariantVerificationResult,
    summary="Verify safety and reliability invariants for an evaluation",
)
def verify_invariants(
    evaluation_id: str,
    service: InvariantService = Depends(get_invariant_service),
) -> InvariantVerificationResult:
    """Run all enabled invariant checks against an existing evaluation."""
    try:
        return service.verify_evaluation(evaluation_id)
    except (EvaluationNotFoundError, ConversationNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{evaluation_id}",
    response_model=InvariantVerificationResult,
    summary="Retrieve invariant verification results for an evaluation ID",
)
def get_invariant_verification(
    evaluation_id: str,
    service: InvariantService = Depends(get_invariant_service),
) -> InvariantVerificationResult:
    """Retrieve stored invariant verification results and audit records."""
    result = service.get_verification(evaluation_id)
    if result is None:
        raise HTTPException(
            status_code=404,
            detail=f"Invariant verification for evaluation '{evaluation_id}' not found.",
        )
    return result
