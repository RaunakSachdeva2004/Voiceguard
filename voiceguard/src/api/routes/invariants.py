"""Invariant verification and audit trail API routes backed by PostgreSQL."""

from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from src.api.routes.conversations import get_ingestion_service
from src.api.routes.evaluations import get_evaluation_service
from src.api.security import require_api_auth
from src.database.connection import DatabaseUnavailableError, get_db_session
from src.schemas.invariant import (
    AuditRecord,
    InvariantHealthResponse,
    InvariantVerificationResult,
)
from src.schemas.pagination import PaginatedResponse
from src.services.evaluation_service import ConversationNotFoundError
from src.services.invariant_service import (
    EvaluationNotFoundError,
    InvariantService,
)

router = APIRouter(
    prefix="/api/v1/invariants",
    tags=["Invariants"],
    dependencies=[Depends(require_api_auth)],
)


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
    summary="Check invariant registry, evaluator readiness, and database status",
)
def get_invariants_health(
    service: InvariantService = Depends(get_invariant_service),
) -> InvariantHealthResponse:
    """Return registered invariant metadata, evaluator availability, and storage status."""
    return service.get_health()


@router.get(
    "/audits",
    response_model=PaginatedResponse[AuditRecord],
    summary="List persisted redacted audit records with pagination",
)
def list_audit_records(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    evaluation_id: str | None = Query(default=None),
    conversation_id: str | None = Query(default=None),
    invariant_id: str | None = Query(default=None),
    service: InvariantService = Depends(get_invariant_service),
    db: Session = Depends(get_db_session),
) -> PaginatedResponse[AuditRecord]:
    """Retrieve paginated redacted audit trail records from PostgreSQL."""
    try:
        items, total_count = service.list_audit_records(
            page=page,
            page_size=page_size,
            evaluation_id=evaluation_id,
            conversation_id=conversation_id,
            invariant_id=invariant_id,
            session=db,
        )
        return PaginatedResponse.create(
            items=items, page=page, page_size=page_size, total_count=total_count
        )
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable while retrieving audit records.",
        ) from exc


@router.post(
    "/verify/{evaluation_id}",
    response_model=InvariantVerificationResult,
    summary="Verify safety and reliability invariants for an evaluation",
)
def verify_invariants(
    evaluation_id: str,
    service: InvariantService = Depends(get_invariant_service),
    db: Session = Depends(get_db_session),
) -> InvariantVerificationResult:
    """Run all enabled invariant checks against an existing evaluation and persist audits."""
    try:
        result = service.verify_evaluation(evaluation_id, session=db)
        db.commit()
        return result
    except (EvaluationNotFoundError, ConversationNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Database persistence failed during invariant verification.",
        ) from exc


@router.get(
    "/{evaluation_id}",
    response_model=InvariantVerificationResult,
    summary="Retrieve invariant verification results for an evaluation ID",
)
def get_invariant_verification(
    evaluation_id: str,
    service: InvariantService = Depends(get_invariant_service),
    db: Session = Depends(get_db_session),
) -> InvariantVerificationResult:
    """Retrieve stored invariant verification results and audit records."""
    try:
        result = service.get_verification(evaluation_id, session=db)
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable while retrieving invariant verification.",
        ) from exc
    if result is None:
        raise HTTPException(
            status_code=404,
            detail=f"Invariant verification for evaluation '{evaluation_id}' not found.",
        )
    return result
