"""Conversation ingestion orchestration service."""

import logging
from pathlib import Path
from typing import Any

from src.config import Settings
from src.ingestion.parser import ParseError, parse_csv_bytes, parse_json_bytes
from src.ingestion.validator import validate_and_normalize_batch, validate_upload_size
from src.schemas.conversation import (
    AcceptedConversationSummary,
    IngestionErrorDetail,
    IngestionResponse,
    NormalizedConversation,
)

logger = logging.getLogger(__name__)

ALLOWED_EXTENSIONS = {".json", ".csv"}


class IngestionService:
    """Coordinates parsing, validation, normalization, and temporary retrieval."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._accepted_store: dict[str, NormalizedConversation] = {}

    def ingest_file(
        self,
        filename: str | None,
        raw_bytes: bytes,
    ) -> IngestionResponse:
        """Parse, validate, and normalize an uploaded JSON or CSV file."""
        size_error = validate_upload_size(raw_bytes, self._settings)
        if size_error is not None:
            raise ParseError("file", size_error, status_code=413)

        ext = Path(filename or "").suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise ParseError(
                "file",
                f"Unsupported file type '{ext or 'unknown'}'. Only .json and .csv files are accepted.",
                status_code=400,
            )

        if ext == ".json":
            raw_items = parse_json_bytes(raw_bytes)
        else:
            raw_items = parse_csv_bytes(raw_bytes)

        logger.info(
            "Parsed uploaded %s file containing %d conversation record(s)",
            ext,
            len(raw_items),
        )
        return self.ingest_records(raw_items)

    def ingest_single(self, raw_record: Any) -> IngestionResponse:
        """Validate and normalize a single conversation JSON payload."""
        return self.ingest_records([raw_record])

    def ingest_records(self, raw_items: list[Any]) -> IngestionResponse:
        """Validate and normalize a batch of raw conversation records."""
        total_received = len(raw_items)
        accepted_models, errors = validate_and_normalize_batch(
            raw_items, self._settings
        )

        for conv in accepted_models:
            self._accepted_store[conv.conversation_id] = conv

        summaries = [
            AcceptedConversationSummary(
                conversation_id=conv.conversation_id,
                evaluation_id=conv.evaluation_id,
                agent_id=conv.agent_id,
                status=conv.status,
                message_count=len(conv.messages),
                timestamp=conv.timestamp,
            )
            for conv in accepted_models
        ]

        accepted_count = len(summaries)
        rejected_count = total_received - accepted_count

        if accepted_count == total_received and total_received > 0:
            status = "success"
        elif accepted_count > 0:
            status = "partial_success"
        else:
            status = "failed"

        logger.info(
            "Ingestion batch completed: status=%s total=%d accepted=%d rejected=%d errors=%d",
            status,
            total_received,
            accepted_count,
            rejected_count,
            len(errors),
        )

        return IngestionResponse(
            status=status,
            total_received=total_received,
            accepted=accepted_count,
            rejected=rejected_count,
            conversations=summaries,
            errors=errors,
        )

    def get_conversation(self, conversation_id: str) -> NormalizedConversation | None:
        """Retrieve a previously accepted conversation from the in-memory store."""
        return self._accepted_store.get(conversation_id.strip())

    def list_conversations(self) -> list[AcceptedConversationSummary]:
        """List summaries of all accepted conversations in the in-memory store."""
        return [
            AcceptedConversationSummary(
                conversation_id=conv.conversation_id,
                evaluation_id=conv.evaluation_id,
                agent_id=conv.agent_id,
                status=conv.status,
                message_count=len(conv.messages),
                timestamp=conv.timestamp,
            )
            for conv in self._accepted_store.values()
        ]


def build_parse_error_response(exc: ParseError) -> IngestionResponse:
    """Convert a ParseError into a structured IngestionResponse."""
    return IngestionResponse(
        status="failed",
        total_received=0,
        accepted=0,
        rejected=0,
        conversations=[],
        errors=[
            IngestionErrorDetail(
                index=None,
                conversation_id=None,
                field=exc.field,
                error=exc.message,
            )
        ],
    )
