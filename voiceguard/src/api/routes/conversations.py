"""Conversation ingestion and retrieval API routes."""

from functools import lru_cache
from typing import Any

from fastapi import APIRouter, Body, Depends, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse

from src.config import get_settings
from src.ingestion.parser import ParseError
from src.schemas.conversation import (
    AcceptedConversationSummary,
    IngestionErrorDetail,
    IngestionResponse,
    NormalizedConversation,
)
from src.services.ingestion_service import (
    IngestionService,
    build_parse_error_response,
)

router = APIRouter(prefix="/api/v1/conversations", tags=["Conversations"])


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
) -> JSONResponse:
    """Accept a multipart JSON or CSV file, validate, and normalize conversations."""
    try:
        raw_bytes = await file.read()
        result = service.ingest_file(filename=file.filename, raw_bytes=raw_bytes)
        return _response_with_status(result)
    except ParseError as exc:
        error_response = build_parse_error_response(exc)
        return JSONResponse(
            status_code=exc.status_code,
            content=error_response.model_dump(mode="json"),
        )


@router.post(
    "",
    response_model=IngestionResponse,
    summary="Ingest a single conversation JSON payload",
)
def ingest_single_conversation(
    payload: Any = Body(...),
    service: IngestionService = Depends(get_ingestion_service),
) -> JSONResponse:
    """Validate and normalize a single conversation submitted as JSON."""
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

    result = service.ingest_single(payload)
    return _response_with_status(result)


@router.post(
    "/batch",
    response_model=IngestionResponse,
    summary="Ingest a batch of conversations as JSON",
)
def ingest_batch_conversations(
    payload: Any = Body(...),
    service: IngestionService = Depends(get_ingestion_service),
) -> JSONResponse:
    """Validate and normalize multiple conversations submitted as JSON."""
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

    result = service.ingest_records(records)
    return _response_with_status(result)


@router.get(
    "",
    response_model=list[AcceptedConversationSummary],
    summary="List all accepted conversations",
)
def list_conversations(
    service: IngestionService = Depends(get_ingestion_service),
) -> list[AcceptedConversationSummary]:
    """List summaries of all conversations currently in the in-memory store."""
    return service.list_conversations()


@router.get(
    "/{conversation_id}",
    response_model=NormalizedConversation,
    summary="Retrieve an accepted normalized conversation",
)
def get_conversation(
    conversation_id: str,
    service: IngestionService = Depends(get_ingestion_service),
) -> NormalizedConversation:
    """Retrieve a previously accepted conversation by ID."""
    conversation = service.get_conversation(conversation_id)
    if conversation is None:
        raise HTTPException(
            status_code=404,
            detail=f"Conversation '{conversation_id}' not found.",
        )
    return conversation
