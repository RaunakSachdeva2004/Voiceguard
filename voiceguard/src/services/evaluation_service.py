"""End-to-end safety evaluation orchestration service backed by PostgreSQL."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import logging
import threading
import time
from typing import Any
import uuid

from sqlalchemy.orm import Session, sessionmaker

from src.config import Settings
from src.database.connection import get_session_factory
from src.observability import conversation_id_var, evaluation_id_var
from src.database.repositories.audits import AuditRepository
from src.database.repositories.evaluations import EvaluationRepository
from src.database.repositories.findings import FindingRepository
from src.evaluators.base import BaseEvaluator
from src.evaluators.evaluation_aggregator import EvaluationAggregator
from src.evaluators.llm_evaluator import LLMEvaluator
from src.evaluators.pii_detector import PIIDetector
from src.evaluators.rule_engine import RuleEngine
from src.invariants.invariant_checker import InvariantVerificationEngine
from src.schemas.conversation import NormalizedConversation
from src.schemas.evaluation import (
    BatchEvaluationError,
    BatchEvaluationResponse,
    EvaluationFinding,
    EvaluationHealthResponse,
    EvaluationResult,
    EvaluatorHealthItem,
    InvariantSummary,
)
from src.schemas.invariant import AuditRecord, InvariantVerificationResult
from src.services.ingestion_service import IngestionService

logger = logging.getLogger(__name__)


class ConversationNotFoundError(LookupError):
    """Raised when a requested conversation_id is not in PostgreSQL."""


class EvaluationService:
    """Coordinates safety evaluation execution and PostgreSQL persistence."""

    def __init__(
        self,
        settings: Settings,
        ingestion_service: IngestionService,
        aggregator: EvaluationAggregator | None = None,
        evaluation_repo: EvaluationRepository | None = None,
        audit_repo: AuditRepository | None = None,
        finding_repo: FindingRepository | None = None,
        session_factory: sessionmaker[Session] | None = None,
    ) -> None:
        self._settings = settings
        self._ingestion_service = ingestion_service
        if aggregator is not None:
            self._aggregator = aggregator
        else:
            self._aggregator = EvaluationAggregator(
                evaluators=[
                    RuleEngine(),
                    PIIDetector(),
                    LLMEvaluator(settings=settings),
                ]
            )
        self._eval_repo = evaluation_repo or EvaluationRepository()
        self._audit_repo = audit_repo or AuditRepository()
        self._finding_repo = finding_repo or FindingRepository()
        self._session_factory = session_factory
        self._invariant_engine = InvariantVerificationEngine()
        self._lock = threading.Lock()
        self._eval_latencies_ms: list[float] = []
        self._evaluator_durations_ms: dict[str, list[float]] = {}
        self._evaluator_failures: dict[str, int] = {}
        self._total_evaluator_failures: int = 0
        self._first_eval_ts: float | None = None
        self._last_eval_ts: float | None = None

    def _get_session_factory(self) -> sessionmaker[Session]:
        if self._session_factory is not None:
            return self._session_factory
        return get_session_factory(self._settings)

    @property
    def deterministic_evaluators(self) -> list[BaseEvaluator]:
        """Return configured deterministic evaluators for reproducibility checks."""
        return [
            ev
            for ev in self._aggregator.evaluators
            if ev.source in {"rule_engine", "pii_detector"}
        ]

    def evaluate_conversation(
        self, conversation_id: str, session: Session | None = None
    ) -> EvaluationResult:
        """Evaluate a previously ingested conversation and persist the result."""
        conversation = self._ingestion_service.get_conversation(
            conversation_id, session=session
        )
        if conversation is None:
            raise ConversationNotFoundError(
                f"Conversation '{conversation_id}' not found in database."
            )
        return self.evaluate_normalized(conversation, session=session)

    def evaluate_normalized(
        self,
        conversation: NormalizedConversation,
        session: Session | None = None,
    ) -> EvaluationResult:
        """Run evaluation + invariants and persist all records transactionally."""
        t0 = time.perf_counter()

        # Check if this evaluation_id is already persisted; if so, generate a fresh UUID
        if session is not None:
            already_evaluated = self._eval_repo.exists(
                session, conversation.evaluation_id
            )
        else:
            factory = self._get_session_factory()
            with factory() as db:
                already_evaluated = self._eval_repo.exists(
                    db, conversation.evaluation_id
                )

        if already_evaluated:
            eval_conv = conversation.model_copy(
                update={"evaluation_id": str(uuid.uuid4())}
            )
        else:
            eval_conv = conversation

        tok_conv = conversation_id_var.set(eval_conv.conversation_id)
        tok_eval = evaluation_id_var.set(eval_conv.evaluation_id)
        try:
            return self._execute_and_persist_evaluation(eval_conv, t0, session)
        finally:
            conversation_id_var.reset(tok_conv)
            evaluation_id_var.reset(tok_eval)

    def _execute_and_persist_evaluation(
        self,
        eval_conv: NormalizedConversation,
        t0: float,
        session: Session | None,
    ) -> EvaluationResult:
        """Execute evaluators and invariants, persist transactionally, and record metrics."""
        result = self._aggregator.evaluate(eval_conv)
        inv_result = self._invariant_engine.verify(
            result,
            eval_conv,
            deterministic_evaluators=self.deterministic_evaluators,
        )
        inv_result = inv_result.model_copy(update={"storage_mode": "postgresql"})
        result = result.model_copy(
            update={
                "invariant_summary": InvariantSummary(
                    verification_id=inv_result.verification_id,
                    overall_status=inv_result.overall_status,
                    total_invariants=inv_result.total_invariants,
                    passed_count=inv_result.passed_count,
                    violated_count=inv_result.violated_count,
                    inconclusive_count=inv_result.inconclusive_count,
                    not_applicable_count=inv_result.not_applicable_count,
                    critical_breaches=inv_result.critical_breaches,
                )
            }
        )

        # Persist evaluation, findings, unique incidents, invariants, and audits atomically
        if session is not None:
            self._eval_repo.create_evaluation(session, result, inv_result=inv_result)
            session.flush()
        else:
            factory = self._get_session_factory()
            with factory() as db:
                try:
                    self._eval_repo.create_evaluation(db, result, inv_result=inv_result)
                    db.commit()
                except Exception:
                    db.rollback()
                    raise

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        now_ts = time.perf_counter()
        with self._lock:
            self._eval_latencies_ms.append(elapsed_ms)
            for src, status_item in result.evaluator_statuses.items():
                if status_item.status == "completed":
                    self._evaluator_durations_ms.setdefault(src, []).append(
                        status_item.duration_ms
                    )
                elif status_item.status in {"failed", "timeout", "error"}:
                    self._evaluator_failures[src] = (
                        self._evaluator_failures.get(src, 0) + 1
                    )
                    self._total_evaluator_failures += 1
            if self._first_eval_ts is None:
                self._first_eval_ts = now_ts
            self._last_eval_ts = now_ts

        logger.info(
            "Evaluation persisted: evaluation_id=%s conversation_id=%s status=%s violations=%d",
            result.evaluation_id,
            result.conversation_id,
            result.evaluation_status,
            result.total_violations,
            extra={
                "conversation_id": result.conversation_id,
                "evaluation_id": result.evaluation_id,
                "duration_ms": round(elapsed_ms, 2),
                "evaluator_status": result.evaluation_status,
                "invariant_status": inv_result.overall_status,
            },
        )
        return result

    def evaluate_batch(
        self,
        conversation_ids: list[str],
        batch_size: int | None = None,
        max_workers: int | None = None,
    ) -> BatchEvaluationResponse:
        """Evaluate multiple previously ingested conversations with chunking and concurrency."""
        chunk_size = max(1, batch_size or self._settings.evaluation_batch_size)
        workers = max(1, max_workers or self._settings.evaluation_max_workers)
        results: list[EvaluationResult] = []
        errors: list[BatchEvaluationError] = []

        def _eval_one(
            item: tuple[str, NormalizedConversation | None],
        ) -> tuple[EvaluationResult | None, BatchEvaluationError | None]:
            conv_id, conversation = item
            if conversation is None:
                return None, BatchEvaluationError(
                    conversation_id=conv_id,
                    error=f"Conversation '{conv_id}' not found.",
                )
            try:
                return self.evaluate_normalized(conversation), None
            except Exception as exc:  # noqa: BLE001
                return None, BatchEvaluationError(
                    conversation_id=conv_id,
                    error=str(exc),
                )

        for start in range(0, len(conversation_ids), chunk_size):
            chunk_ids = [cid.strip() for cid in conversation_ids[start : start + chunk_size]]
            found_map = self._ingestion_service.get_conversations_by_ids(chunk_ids)
            chunk_items = [(cid, found_map.get(cid)) for cid in chunk_ids]

            if workers > 1 and len(chunk_items) > 1:
                with ThreadPoolExecutor(
                    max_workers=min(workers, len(chunk_items))
                ) as pool:
                    outcomes = list(pool.map(_eval_one, chunk_items))
            else:
                outcomes = [_eval_one(item) for item in chunk_items]

            for res, err in outcomes:
                if res is not None:
                    results.append(res)
                elif err is not None:
                    errors.append(err)

        total_requested = len(conversation_ids)
        evaluated = len(results)
        failed = len(errors)

        if evaluated == total_requested and total_requested > 0:
            status = "completed"
        elif evaluated > 0:
            status = "partial"
        else:
            status = "failed"

        return BatchEvaluationResponse(
            status=status,
            total_requested=total_requested,
            evaluated=evaluated,
            failed=failed,
            results=results,
            errors=errors,
        )

    def get_evaluation(
        self, evaluation_id: str, session: Session | None = None
    ) -> EvaluationResult | None:
        """Retrieve a single evaluation result by evaluation_id from PostgreSQL."""
        if session is not None:
            return self._eval_repo.get_by_id(session, evaluation_id)
        factory = self._get_session_factory()
        with factory() as db:
            return self._eval_repo.get_by_id(db, evaluation_id)

    def list_evaluations(
        self,
        page: int = 1,
        page_size: int | None = None,
        status: str | None = None,
        session: Session | None = None,
    ) -> tuple[list[EvaluationResult], int]:
        """List paginated evaluations from PostgreSQL."""
        resolved_size = min(
            page_size or self._settings.default_page_size,
            self._settings.max_page_size,
        )
        if session is not None:
            return self._eval_repo.list_paginated(
                session, page=page, page_size=resolved_size, status=status
            )
        factory = self._get_session_factory()
        with factory() as db:
            return self._eval_repo.list_paginated(
                db, page=page, page_size=resolved_size, status=status
            )

    def get_invariant_result(
        self, evaluation_id: str, session: Session | None = None
    ) -> InvariantVerificationResult | None:
        """Retrieve stored invariant verification result for an evaluation_id."""
        if session is not None:
            return self._audit_repo.get_verification_by_evaluation(session, evaluation_id)
        factory = self._get_session_factory()
        with factory() as db:
            return self._audit_repo.get_verification_by_evaluation(db, evaluation_id)

    def store_invariant_result(
        self,
        evaluation_id: str,
        inv_result: InvariantVerificationResult,
        session: Session | None = None,
    ) -> None:
        """Persist invariant verification results and redacted audit records."""
        persisted = inv_result.model_copy(
            update={"evaluation_id": evaluation_id.strip(), "storage_mode": "postgresql"}
        )
        if session is not None:
            self._audit_repo.save_verification(session, persisted)
            session.flush()
            return
        factory = self._get_session_factory()
        with factory() as db:
            try:
                self._audit_repo.save_verification(db, persisted)
                db.commit()
            except Exception:
                db.rollback()
                raise

    def get_conversation_history(
        self,
        conversation_id: str,
        page: int = 1,
        page_size: int | None = None,
        session: Session | None = None,
    ) -> tuple[list[EvaluationResult], int]:
        """Retrieve paginated evaluation history for a conversation_id, newest first."""
        resolved_size = min(
            page_size or self._settings.default_page_size,
            self._settings.max_page_size,
        )
        if session is not None:
            return self._eval_repo.get_by_conversation_id(
                session, conversation_id, page=page, page_size=resolved_size
            )
        factory = self._get_session_factory()
        with factory() as db:
            return self._eval_repo.get_by_conversation_id(
                db, conversation_id, page=page, page_size=resolved_size
            )

    def list_findings(
        self,
        page: int = 1,
        page_size: int | None = None,
        evaluation_id: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        source: str | None = None,
        session: Session | None = None,
    ) -> tuple[list[EvaluationFinding], int]:
        """List paginated findings from PostgreSQL."""
        resolved_size = min(
            page_size or self._settings.default_page_size,
            self._settings.max_page_size,
        )
        if session is not None:
            return self._finding_repo.list_paginated(
                session,
                page=page,
                page_size=resolved_size,
                evaluation_id=evaluation_id,
                severity=severity,
                category=category,
                source=source,
            )
        factory = self._get_session_factory()
        with factory() as db:
            return self._finding_repo.list_paginated(
                db,
                page=page,
                page_size=resolved_size,
                evaluation_id=evaluation_id,
                severity=severity,
                category=category,
                source=source,
            )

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
        resolved_size = min(
            page_size or self._settings.default_page_size,
            self._settings.max_page_size,
        )
        if session is not None:
            return self._audit_repo.list_audit_records(
                session,
                page=page,
                page_size=resolved_size,
                evaluation_id=evaluation_id,
                conversation_id=conversation_id,
                invariant_id=invariant_id,
            )
        factory = self._get_session_factory()
        with factory() as db:
            return self._audit_repo.list_audit_records(
                db,
                page=page,
                page_size=resolved_size,
                evaluation_id=evaluation_id,
                conversation_id=conversation_id,
                invariant_id=invariant_id,
            )

    def get_performance_metrics(self) -> dict[str, Any]:
        """Return runtime latency/throughput metrics plus PostgreSQL summary counts."""
        with self._lock:
            latencies = sorted(self._eval_latencies_ms)
            evaluator_durations = {
                src: list(vals) for src, vals in self._evaluator_durations_ms.items()
            }
            evaluator_failures = dict(self._evaluator_failures)
            total_evaluator_failures = self._total_evaluator_failures
            total_processed = len(latencies)

        def _pct(ordered: list[float], pct: float) -> float:
            if not ordered:
                return 0.0
            if len(ordered) == 1:
                return ordered[0]
            idx = (pct / 100.0) * (len(ordered) - 1)
            lo = int(idx)
            hi = min(lo + 1, len(ordered) - 1)
            frac = idx - lo
            return ordered[lo] * (1.0 - frac) + ordered[hi] * frac

        avg_ms = sum(latencies) / total_processed if total_processed else 0.0
        total_eval_s = sum(latencies) / 1000.0
        throughput_cps = (total_processed / total_eval_s) if total_eval_s > 0 else 0.0

        evaluator_avg_ms = {
            src: round(sum(vals) / len(vals), 3) if vals else 0.0
            for src, vals in evaluator_durations.items()
        }

        db_summary: dict[str, Any] = {}
        try:
            factory = self._get_session_factory()
            with factory() as db:
                db_summary = self._eval_repo.get_summary_counts(db)
        except Exception:  # noqa: BLE001
            db_summary = {"error": "unavailable"}

        return {
            "conversations_processed": total_processed,
            "total_evaluations": db_summary.get("total_evaluations", total_processed),
            "violation_counts": db_summary.get("findings_by_severity", {}),
            "evaluator_failures": evaluator_failures,
            "total_evaluator_failures": total_evaluator_failures,
            "database_health": "unavailable" if "error" in db_summary else "connected",
            "avg_latency_ms": round(avg_ms, 3),
            "p50_latency_ms": round(_pct(latencies, 50.0), 3),
            "p95_latency_ms": round(_pct(latencies, 95.0), 3),
            "p99_latency_ms": round(_pct(latencies, 99.0), 3),
            "max_latency_ms": round(latencies[-1], 3) if latencies else 0.0,
            "throughput_conv_per_sec": round(throughput_cps, 3),
            "evaluator_avg_ms": evaluator_avg_ms,
            "database_summary": db_summary,
        }

    def get_health(self) -> EvaluationHealthResponse:
        """Return availability and configuration status of all evaluators."""
        evaluators_health: dict[str, EvaluatorHealthItem] = {}
        deterministic_ok = True

        for evaluator in self._aggregator.evaluators:
            available = evaluator.is_available()
            if evaluator.source in {"rule_engine", "pii_detector"} and not available:
                deterministic_ok = False
            evaluators_health[evaluator.source] = EvaluatorHealthItem(
                available=available,
                status="available" if available else "unavailable",
                detail=evaluator.availability_detail(),
            )

        return EvaluationHealthResponse(
            status="healthy" if deterministic_ok else "degraded",
            evaluators=evaluators_health,
        )
