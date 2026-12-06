"""Safety evaluation API routes."""

from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool

from src.api.routes.conversations import get_ingestion_service
from src.config import get_settings
from src.schemas.evaluation import (
    BatchEvaluationRequest,
    BatchEvaluationResponse,
    EvaluationHealthResponse,
    EvaluationResult,
)
from src.services.evaluation_service import (
    ConversationNotFoundError,
    EvaluationService,
)

router = APIRouter(prefix="/api/v1/evaluations", tags=["Evaluations"])


@lru_cache(maxsize=1)
def get_evaluation_service() -> EvaluationService:
    """Return shared EvaluationService instance."""
    return EvaluationService(
        settings=get_settings(),
        ingestion_service=get_ingestion_service(),
    )


@router.get(
    "/health",
    response_model=EvaluationHealthResponse,
    summary="Check evaluator availability and configuration status",
)
def get_evaluations_health(
    service: EvaluationService = Depends(get_evaluation_service),
) -> EvaluationHealthResponse:
    """Return availability status for rule engine, PII detector, and LLM evaluator."""
    return service.get_health()


@router.post(
    "/batch",
    response_model=BatchEvaluationResponse,
    summary="Evaluate multiple accepted conversations",
)
async def evaluate_batch(
    payload: BatchEvaluationRequest,
    service: EvaluationService = Depends(get_evaluation_service),
) -> BatchEvaluationResponse:
    """Run safety evaluation across a list of previously ingested conversation IDs."""
    return await run_in_threadpool(
        service.evaluate_batch,
        payload.conversation_ids,
        payload.batch_size,
        payload.max_workers,
    )


@router.get(
    "/conversation/{conversation_id}",
    response_model=list[EvaluationResult],
    summary="Retrieve evaluation history for a conversation",
)
def get_conversation_evaluation_history(
    conversation_id: str,
    service: EvaluationService = Depends(get_evaluation_service),
) -> list[EvaluationResult]:
    """Return all evaluation results recorded for the given conversation ID."""
    history = service.get_conversation_history(conversation_id)
    if not history:
        raise HTTPException(
            status_code=404,
            detail=f"No evaluations found for conversation '{conversation_id}'.",
        )
    return history


@router.post(
    "/{conversation_id}",
    response_model=EvaluationResult,
    summary="Evaluate a previously ingested conversation",
)
async def evaluate_conversation(
    conversation_id: str,
    service: EvaluationService = Depends(get_evaluation_service),
) -> EvaluationResult:
    """Execute safety evaluation on an accepted conversation by ID."""
    try:
        return await run_in_threadpool(service.evaluate_conversation, conversation_id)
    except ConversationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/{evaluation_id}",
    response_model=EvaluationResult,
    summary="Retrieve an evaluation result by evaluation ID",
)
def get_evaluation_result(
    evaluation_id: str,
    service: EvaluationService = Depends(get_evaluation_service),
) -> EvaluationResult:
    """Retrieve a stored evaluation result by its evaluation ID."""
    result = service.get_evaluation(evaluation_id)
    if result is None:
        raise HTTPException(
            status_code=404,
            detail=f"Evaluation '{evaluation_id}' not found.",
        )
    return result
