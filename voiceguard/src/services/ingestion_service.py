"""Conversation ingestion orchestration service backed by PostgreSQL."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from src.config import Settings
from src.database.connection import get_session_factory
from src.database.repositories.conversations import ConversationRepository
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
    """Coordinates parsing, validation, normalization, and PostgreSQL persistence."""

    def __init__(
        self,
        settings: Settings,
        repository: ConversationRepository | None = None,
        session_factory: sessionmaker[Session] | None = None,
    ) -> None:
        self._settings = settings
        self._repo = repository or ConversationRepository()
        self._session_factory = session_factory

    def _get_session_factory(self) -> sessionmaker[Session]:
        if self._session_factory is not None:
            return self._session_factory
        return get_session_factory(self._settings)

    def ingest_file(
        self,
        filename: str | None,
        raw_bytes: bytes,
        session: Session | None = None,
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
        return self.ingest_records(raw_items, session=session)

    def ingest_single(
        self, raw_record: Any, session: Session | None = None
    ) -> IngestionResponse:
        """Validate and normalize a single conversation JSON payload."""
        return self.ingest_records([raw_record], session=session)

    def ingest_records(
        self, raw_items: list[Any], session: Session | None = None
    ) -> IngestionResponse:
        """Validate, normalize, and persist a batch of raw conversation records."""
        total_received = len(raw_items)
        accepted_models, errors = validate_and_normalize_batch(
            raw_items, self._settings
        )

        raw_map: dict[str, dict[str, Any]] | None = None
        if self._settings.store_raw_payload:
            raw_map = {}
            for item in raw_items:
                if isinstance(item, dict) and item.get("conversation_id"):
                    raw_map[str(item["conversation_id"]).strip()] = item

        persisted_models = accepted_models
        if accepted_models:
            if session is not None:
                _, duplicate_rejections = self._repo.create_batch(
                    session, accepted_models, raw_map=raw_map
                )
                session.flush()
            else:
                factory = self._get_session_factory()
                with factory() as db:
                    try:
                        _, duplicate_rejections = self._repo.create_batch(
                            db, accepted_models, raw_map=raw_map
                        )
                        db.commit()
                    except Exception:
                        db.rollback()
                        raise

            if duplicate_rejections:
                dup_ids = {conv.conversation_id for conv, _ in duplicate_rejections}
                persisted_models = [
                    conv
                    for conv in accepted_models
                    if conv.conversation_id not in dup_ids
                ]
                for conv, msg in duplicate_rejections:
                    errors.append(
                        IngestionErrorDetail(
                            index=None,
                            conversation_id=conv.conversation_id,
                            field="conversation_id",
                            error=msg,
                        )
                    )

        summaries = [
            AcceptedConversationSummary(
                conversation_id=conv.conversation_id,
                evaluation_id=conv.evaluation_id,
                agent_id=conv.agent_id,
                status=conv.status,
                message_count=len(conv.messages),
                timestamp=conv.timestamp,
            )
            for conv in persisted_models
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

    def get_conversation(
        self, conversation_id: str, session: Session | None = None
    ) -> NormalizedConversation | None:
        """Retrieve a previously accepted conversation from PostgreSQL."""
        if session is not None:
            return self._repo.get_by_id(session, conversation_id)
        factory = self._get_session_factory()
        with factory() as db:
            return self._repo.get_by_id(db, conversation_id)

    def get_conversations_by_ids(
        self, conversation_ids: list[str], session: Session | None = None
    ) -> dict[str, NormalizedConversation]:
        """Retrieve multiple conversations in a single database query."""
        if session is not None:
            return self._repo.get_many_by_ids(session, conversation_ids)
        factory = self._get_session_factory()
        with factory() as db:
            return self._repo.get_many_by_ids(db, conversation_ids)

    def list_conversations(
        self,
        page: int = 1,
        page_size: int | None = None,
        agent_id: str | None = None,
        session: Session | None = None,
    ) -> tuple[list[AcceptedConversationSummary], int]:
        """List paginated summaries of accepted conversations from PostgreSQL."""
        resolved_size = min(
            page_size or self._settings.default_page_size,
            self._settings.max_page_size,
        )
        if session is not None:
            return self._repo.list_paginated(
                session, page=page, page_size=resolved_size, agent_id=agent_id
            )
        factory = self._get_session_factory()
        with factory() as db:
            return self._repo.list_paginated(
                db, page=page, page_size=resolved_size, agent_id=agent_id
            )

    def delete_conversation(
        self, conversation_id: str, session: Session | None = None
    ) -> bool:
        """Delete a conversation and cascade-delete its dependent records."""
        if session is not None:
            deleted = self._repo.delete_by_id(session, conversation_id)
            session.flush()
            return deleted
        factory = self._get_session_factory()
        with factory() as db:
            try:
                deleted = self._repo.delete_by_id(db, conversation_id)
                db.commit()
                return deleted
            except Exception:
                db.rollback()
                raise

    def enforce_retention(
        self,
        retention_days: int | None = None,
        session: Session | None = None,
        now: datetime | None = None,
    ) -> int:
        """Delete conversations older than retention_days and return deleted count."""
        days = retention_days if retention_days is not None else self._settings.retention_days
        reference_time = now if now is not None else datetime.now(timezone.utc)
        if reference_time.tzinfo is None:
            reference_time = reference_time.replace(tzinfo=timezone.utc)
        cutoff = reference_time - timedelta(days=days)
        if session is not None:
            deleted = self._repo.delete_older_than(session, cutoff)
            session.flush()
            logger.info(
                "Retention purge executed: retention_days=%d deleted=%d",
                days,
                deleted,
                extra={"retention_days": days, "deleted_conversations": deleted},
            )
            return deleted
        factory = self._get_session_factory()
        with factory() as db:
            try:
                deleted = self._repo.delete_older_than(db, cutoff)
                db.commit()
                logger.info(
                    "Retention purge executed: retention_days=%d deleted=%d",
                    days,
                    deleted,
                    extra={"retention_days": days, "deleted_conversations": deleted},
                )
                return deleted
            except Exception:
                db.rollback()
                raise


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
