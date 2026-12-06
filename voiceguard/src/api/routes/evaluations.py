"""Safety evaluation API routes backed by PostgreSQL."""

from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from src.api.routes.conversations import get_ingestion_service
from src.api.security import require_api_auth
from src.config import get_settings
from src.database.connection import DatabaseUnavailableError, get_db_session
from src.schemas.evaluation import (
    BatchEvaluationRequest,
    BatchEvaluationResponse,
    EvaluationFinding,
    EvaluationHealthResponse,
    EvaluationResult,
)
from src.schemas.pagination import PaginatedResponse
from src.services.evaluation_service import (
    ConversationNotFoundError,
    EvaluationService,
)

router = APIRouter(
    prefix="/api/v1/evaluations",
    tags=["Evaluations"],
    dependencies=[Depends(require_api_auth)],
)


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


@router.get(
    "",
    response_model=PaginatedResponse[EvaluationResult],
    summary="List persisted evaluations with pagination",
)
def list_evaluations(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    status: str | None = Query(default=None),
    service: EvaluationService = Depends(get_evaluation_service),
    db: Session = Depends(get_db_session),
) -> PaginatedResponse[EvaluationResult]:
    """List paginated evaluation results from PostgreSQL."""
    try:
        items, total_count = service.list_evaluations(
            page=page, page_size=page_size, status=status, session=db
        )
        return PaginatedResponse.create(
            items=items, page=page, page_size=page_size, total_count=total_count
        )
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable while listing evaluations.",
        ) from exc


@router.get(
    "/findings",
    response_model=PaginatedResponse[EvaluationFinding],
    summary="List persisted safety findings with pagination and filters",
)
def list_findings(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    evaluation_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    category: str | None = Query(default=None),
    source: str | None = Query(default=None),
    service: EvaluationService = Depends(get_evaluation_service),
    db: Session = Depends(get_db_session),
) -> PaginatedResponse[EvaluationFinding]:
    """List paginated findings from PostgreSQL."""
    try:
        items, total_count = service.list_findings(
            page=page,
            page_size=page_size,
            evaluation_id=evaluation_id,
            severity=severity,
            category=category,
            source=source,
            session=db,
        )
        return PaginatedResponse.create(
            items=items, page=page, page_size=page_size, total_count=total_count
        )
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable while listing findings.",
        ) from exc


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
    try:
        return await run_in_threadpool(
            service.evaluate_batch,
            payload.conversation_ids,
            payload.batch_size,
            payload.max_workers,
        )
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database persistence failed during batch evaluation.",
        ) from exc


@router.get(
    "/conversation/{conversation_id}",
    response_model=PaginatedResponse[EvaluationResult],
    summary="Retrieve paginated evaluation history for a conversation",
)
def get_conversation_evaluation_history(
    conversation_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    service: EvaluationService = Depends(get_evaluation_service),
    db: Session = Depends(get_db_session),
) -> PaginatedResponse[EvaluationResult]:
    """Return paginated evaluation results recorded for the given conversation ID."""
    try:
        items, total_count = service.get_conversation_history(
            conversation_id, page=page, page_size=page_size, session=db
        )
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable while retrieving evaluation history.",
        ) from exc
    if total_count == 0:
        raise HTTPException(
            status_code=404,
            detail=f"No evaluations found for conversation '{conversation_id}'.",
        )
    return PaginatedResponse.create(
        items=items, page=page, page_size=page_size, total_count=total_count
    )


@router.post(
    "/{conversation_id}",
    response_model=EvaluationResult,
    summary="Evaluate a previously ingested conversation",
)
async def evaluate_conversation(
    conversation_id: str,
    service: EvaluationService = Depends(get_evaluation_service),
) -> EvaluationResult:
    """Execute safety evaluation on an accepted conversation by ID and persist to PostgreSQL."""
    try:
        return await run_in_threadpool(service.evaluate_conversation, conversation_id)
    except ConversationNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database persistence failed during evaluation.",
        ) from exc


@router.get(
    "/{evaluation_id}",
    response_model=EvaluationResult,
    summary="Retrieve an evaluation result by evaluation ID",
)
def get_evaluation_result(
    evaluation_id: str,
    service: EvaluationService = Depends(get_evaluation_service),
    db: Session = Depends(get_db_session),
) -> EvaluationResult:
    """Retrieve a stored evaluation result by its evaluation ID."""
    try:
        result = service.get_evaluation(evaluation_id, session=db)
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable while retrieving evaluation.",
        ) from exc
    if result is None:
        raise HTTPException(
            status_code=404,
            detail=f"Evaluation '{evaluation_id}' not found.",
        )
    return result
