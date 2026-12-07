"""Service layer for invariant verification, audit trail retrieval, and health checks."""

from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from src.database.connection import check_database_health
from src.invariants.invariant_checker import InvariantVerificationEngine
from src.schemas.invariant import (
    AuditRecord,
    InvariantHealthResponse,
    InvariantVerificationResult,
)
from src.services.evaluation_service import (
    ConversationNotFoundError,
    EvaluationService,
)
from src.services.ingestion_service import IngestionService

logger = logging.getLogger(__name__)


class EvaluationNotFoundError(LookupError):
    """Raised when a requested evaluation_id is not in PostgreSQL."""


class InvariantService:
    """Coordinates invariant verification and PostgreSQL audit record retrieval."""

    def __init__(
        self,
        evaluation_service: EvaluationService,
        ingestion_service: IngestionService,
        engine: InvariantVerificationEngine | None = None,
    ) -> None:
        self._evaluation_service = evaluation_service
        self._ingestion_service = ingestion_service
        self._engine = engine or InvariantVerificationEngine()

    @property
    def engine(self) -> InvariantVerificationEngine:
        """Return the underlying InvariantVerificationEngine."""
        return self._engine

    def verify_evaluation(
        self, evaluation_id: str, session: Session | None = None
    ) -> InvariantVerificationResult:
        """Execute invariant checks for an existing evaluation_id and persist audit logs."""
        cleaned_id = evaluation_id.strip()
        eval_result = self._evaluation_service.get_evaluation(
            cleaned_id, session=session
        )
        if eval_result is None:
            raise EvaluationNotFoundError(
                f"Evaluation '{cleaned_id}' not found."
            )

        conversation = self._ingestion_service.get_conversation(
            eval_result.conversation_id, session=session
        )
        if conversation is None:
            raise ConversationNotFoundError(
                f"Conversation '{eval_result.conversation_id}' not found in database."
            )

        inv_result = self._engine.verify(
            evaluation_result=eval_result,
            conversation=conversation,
            deterministic_evaluators=self._evaluation_service.deterministic_evaluators,
        )
        inv_result = inv_result.model_copy(update={"storage_mode": "postgresql"})
        self._evaluation_service.store_invariant_result(
            cleaned_id, inv_result, session=session
        )

        logger.info(
            "Invariant verification persisted: evaluation_id=%s conversation_id=%s "
            "status=%s passed=%d violated=%d inconclusive=%d critical_breaches=%d",
            inv_result.evaluation_id,
            inv_result.conversation_id,
            inv_result.overall_status,
            inv_result.passed_count,
            inv_result.violated_count,
            inv_result.inconclusive_count,
            inv_result.critical_breaches,
        )
        return inv_result

    def get_verification(
        self, evaluation_id: str, session: Session | None = None
    ) -> InvariantVerificationResult | None:
        """Retrieve a stored invariant verification result by evaluation_id."""
        return self._evaluation_service.get_invariant_result(
            evaluation_id, session=session
        )

    def get_audit_records(
        self, evaluation_id: str, session: Session | None = None
    ) -> list[AuditRecord] | None:
        """Retrieve redacted audit records for an evaluation_id."""
        result = self.get_verification(evaluation_id, session=session)
        if result is None:
            return None
        return result.audit_records

    def list_audit_records(
        self,
        page: int = 1,
        page_size: int | None = None,
        evaluation_id: str | None = None,
        conversation_id: str | None = None,
        invariant_id: str | None = None,
        session: Session | None = None,
    ) -> tuple[list[AuditRecord], int]:
        """List paginated redacted audit records from PostgreSQL."""
        return self._evaluation_service.list_audit_records(
            page=page,
            page_size=page_size,
            evaluation_id=evaluation_id,
            conversation_id=conversation_id,
            invariant_id=invariant_id,
            session=session,
        )

    def get_health(self) -> InvariantHealthResponse:
        """Return invariant registry metadata, evaluator status, and DB connectivity."""
        eval_health = self._evaluation_service.get_health()
        db_ok, _ = check_database_health()
        all_invariants = self._engine.registry.metadata_list()
        enabled_count = sum(1 for inv in all_invariants if inv.enabled)
        return InvariantHealthResponse(
            status="healthy" if (eval_health.status == "healthy" and db_ok) else "degraded",
            registered_invariants=len(all_invariants),
            enabled_invariants=enabled_count,
            invariants=all_invariants,
            evaluators=eval_health.evaluators,
            storage_mode="postgresql" if db_ok else "postgresql_unavailable",
        )
