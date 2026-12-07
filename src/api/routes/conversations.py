"""Conversation ingestion, retrieval, pagination, and retention API routes."""

from functools import lru_cache
from typing import Any

from fastapi import APIRouter, Body, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from src.api.security import require_api_auth
from src.config import get_settings
from src.database.connection import DatabaseUnavailableError, get_db_session
from src.ingestion.parser import ParseError
from src.schemas.conversation import (
    AcceptedConversationSummary,
    IngestionErrorDetail,
    IngestionResponse,
    NormalizedConversation,
)
from src.schemas.pagination import PaginatedResponse
from src.services.ingestion_service import (
    IngestionService,
    build_parse_error_response,
)

router = APIRouter(
    prefix="/api/v1/conversations",
    tags=["Conversations"],
    dependencies=[Depends(require_api_auth)],
)


@lru_cache(maxsize=1)
def get_ingestion_service() -> IngestionService:
    """Return shared IngestionService instance."""
    return IngestionService(settings=get_settings())


def _response_with_status(result: IngestionResponse) -> JSONResponse:
    """Return 200 for full/partial success and 422 when all records fail."""
    status_code = 200 if result.accepted > 0 else 422
    return JSONResponse(
        status_code=status_code,
        content=result.model_dump(mode="json"),
    )


@router.post(
    "/upload",
    response_model=IngestionResponse,
    summary="Upload JSON or CSV conversation file",
)
async def upload_conversations(
    file: UploadFile = File(...),
    service: IngestionService = Depends(get_ingestion_service),
    db: Session = Depends(get_db_session),
) -> JSONResponse:
    """Accept a multipart JSON or CSV file, validate, normalize, and persist to PostgreSQL."""
    try:
        raw_bytes = await file.read()
        result = service.ingest_file(
            filename=file.filename, raw_bytes=raw_bytes, session=db
        )
        db.commit()
        return _response_with_status(result)
    except ParseError as exc:
        error_response = build_parse_error_response(exc)
        return JSONResponse(
            status_code=exc.status_code,
            content=error_response.model_dump(mode="json"),
        )
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Database persistence failed during file upload.",
        ) from exc


@router.post(
    "",
    response_model=IngestionResponse,
    summary="Ingest a single conversation JSON payload",
)
def ingest_single_conversation(
    payload: Any = Body(...),
    service: IngestionService = Depends(get_ingestion_service),
    db: Session = Depends(get_db_session),
) -> JSONResponse:
    """Validate, normalize, and persist a single conversation submitted as JSON."""
    if not isinstance(payload, dict):
        error_response = IngestionResponse(
            status="failed",
            total_received=1,
            accepted=0,
            rejected=1,
            conversations=[],
            errors=[
                IngestionErrorDetail(
                    index=0,
                    conversation_id=None,
                    field="body",
                    error="Request body must be a single conversation JSON object.",
                )
            ],
        )
        return JSONResponse(
            status_code=422,
            content=error_response.model_dump(mode="json"),
        )

    try:
        result = service.ingest_single(payload, session=db)
        db.commit()
        return _response_with_status(result)
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Database persistence failed during conversation ingestion.",
        ) from exc


@router.post(
    "/batch",
    response_model=IngestionResponse,
    summary="Ingest a batch of conversations as JSON",
)
def ingest_batch_conversations(
    payload: Any = Body(...),
    service: IngestionService = Depends(get_ingestion_service),
    db: Session = Depends(get_db_session),
) -> JSONResponse:
    """Validate, normalize, and persist multiple conversations submitted as JSON."""
    if isinstance(payload, dict) and isinstance(payload.get("conversations"), list):
        records = payload["conversations"]
    elif isinstance(payload, list):
        records = payload
    else:
        error_response = IngestionResponse(
            status="failed",
            total_received=0,
            accepted=0,
            rejected=0,
            conversations=[],
            errors=[
                IngestionErrorDetail(
                    index=None,
                    conversation_id=None,
                    field="body",
                    error=(
                        "Request body must be a JSON array of conversations or an "
                        "object containing a 'conversations' list."
                    ),
                )
            ],
        )
        return JSONResponse(
            status_code=400,
            content=error_response.model_dump(mode="json"),
        )

    if len(records) == 0:
        error_response = IngestionResponse(
            status="failed",
            total_received=0,
            accepted=0,
            rejected=0,
            conversations=[],
            errors=[
                IngestionErrorDetail(
                    index=None,
                    conversation_id=None,
                    field="body",
                    error="Batch payload cannot be empty.",
                )
            ],
        )
        return JSONResponse(
            status_code=400,
            content=error_response.model_dump(mode="json"),
        )

    try:
        result = service.ingest_records(records, session=db)
        db.commit()
        return _response_with_status(result)
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Database persistence failed during batch ingestion.",
        ) from exc


@router.get(
    "",
    response_model=PaginatedResponse[AcceptedConversationSummary],
    summary="List accepted conversations with pagination",
)
def list_conversations(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    agent_id: str | None = Query(default=None),
    service: IngestionService = Depends(get_ingestion_service),
    db: Session = Depends(get_db_session),
) -> PaginatedResponse[AcceptedConversationSummary]:
    """List paginated summaries of accepted conversations stored in PostgreSQL."""
    try:
        items, total_count = service.list_conversations(
            page=page, page_size=page_size, agent_id=agent_id, session=db
        )
        return PaginatedResponse.create(
            items=items, page=page, page_size=page_size, total_count=total_count
        )
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable while listing conversations.",
        ) from exc


@router.post(
    "/retention/purge",
    summary="Purge conversations older than configured retention window",
)
def purge_expired_conversations(
    retention_days: int | None = Query(default=None, ge=1, le=3650),
    service: IngestionService = Depends(get_ingestion_service),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Delete conversations older than retention_days and cascade dependent data."""
    settings = get_settings()
    days = retention_days if retention_days is not None else settings.retention_days
    try:
        deleted = service.enforce_retention(retention_days=days, session=db)
        db.commit()
        return {
            "status": "completed",
            "retention_days": days,
            "deleted_conversations": deleted,
        }
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Database error while enforcing retention policy.",
        ) from exc


@router.get(
    "/{conversation_id}",
    response_model=NormalizedConversation,
    summary="Retrieve an accepted normalized conversation",
)
def get_conversation(
    conversation_id: str,
    service: IngestionService = Depends(get_ingestion_service),
    db: Session = Depends(get_db_session),
) -> NormalizedConversation:
    """Retrieve a previously accepted conversation by ID from PostgreSQL."""
    try:
        conversation = service.get_conversation(conversation_id, session=db)
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable while retrieving conversation.",
        ) from exc
    if conversation is None:
        raise HTTPException(
            status_code=404,
            detail=f"Conversation '{conversation_id}' not found.",
        )
    return conversation


@router.delete(
    "/{conversation_id}",
    summary="Delete a conversation and its associated evaluations and audits",
)
def delete_conversation(
    conversation_id: str,
    service: IngestionService = Depends(get_ingestion_service),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Delete a conversation and cascade-delete dependent records safely."""
    try:
        deleted = service.delete_conversation(conversation_id, session=db)
        db.commit()
    except (SQLAlchemyError, DatabaseUnavailableError) as exc:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Database error while deleting conversation.",
        ) from exc
    if not deleted:
        raise HTTPException(
            status_code=404,
            detail=f"Conversation '{conversation_id}' not found.",
        )
    return {"status": "deleted", "conversation_id": conversation_id}
