"""Service layer for invariant verification, audit trail retrieval, and health checks."""

import logging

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
    """Raised when a requested evaluation_id is not in the evaluation store."""


class InvariantService:
    """Coordinates invariant verification and in-memory audit record retrieval."""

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

    def verify_evaluation(self, evaluation_id: str) -> InvariantVerificationResult:
        """Execute invariant checks for an existing evaluation_id and store audit logs."""
        cleaned_id = evaluation_id.strip()
        eval_result = self._evaluation_service.get_evaluation(cleaned_id)
        if eval_result is None:
            raise EvaluationNotFoundError(
                f"Evaluation '{cleaned_id}' not found."
            )

        conversation = self._ingestion_service.get_conversation(
            eval_result.conversation_id
        )
        if conversation is None:
            raise ConversationNotFoundError(
                f"Conversation '{eval_result.conversation_id}' not found in ingestion store."
            )

        inv_result = self._engine.verify(
            evaluation_result=eval_result,
            conversation=conversation,
            deterministic_evaluators=self._evaluation_service.deterministic_evaluators,
        )
        self._evaluation_service.store_invariant_result(cleaned_id, inv_result)

        logger.info(
            "Invariant verification completed: evaluation_id=%s conversation_id=%s "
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
        self, evaluation_id: str
    ) -> InvariantVerificationResult | None:
        """Retrieve a stored invariant verification result by evaluation_id."""
        return self._evaluation_service.get_invariant_result(evaluation_id)

    def get_audit_records(
        self, evaluation_id: str
    ) -> list[AuditRecord] | None:
        """Retrieve redacted audit records for an evaluation_id."""
        result = self.get_verification(evaluation_id)
        if result is None:
            return None
        return result.audit_records

    def get_health(self) -> InvariantHealthResponse:
        """Return invariant registry metadata and evaluator availability status."""
        eval_health = self._evaluation_service.get_health()
        all_invariants = self._engine.registry.metadata_list()
        enabled_count = sum(1 for inv in all_invariants if inv.enabled)
        return InvariantHealthResponse(
            status=eval_health.status,
            registered_invariants=len(all_invariants),
            enabled_invariants=enabled_count,
            invariants=all_invariants,
            evaluators=eval_health.evaluators,
            storage_mode="in_memory",
        )
