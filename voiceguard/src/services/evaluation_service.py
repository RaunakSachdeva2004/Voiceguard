"""End-to-end safety evaluation orchestration service."""

from concurrent.futures import ThreadPoolExecutor
import logging
import threading
import time
from typing import Iterator
import uuid

from src.config import Settings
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
    EvaluationHealthResponse,
    EvaluationResult,
    EvaluatorHealthItem,
    InvariantSummary,
)
from src.schemas.invariant import InvariantVerificationResult
from src.services.ingestion_service import IngestionService

logger = logging.getLogger(__name__)


class ConversationNotFoundError(LookupError):
    """Raised when a requested conversation_id is not in the ingestion store."""


class EvaluationService:
    """Coordinates safety evaluation execution and in-memory result retrieval."""

    def __init__(
        self,
        settings: Settings,
        ingestion_service: IngestionService,
        aggregator: EvaluationAggregator | None = None,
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
        self._results_by_id: dict[str, EvaluationResult] = {}
        self._history_by_conversation: dict[str, list[str]] = {}
        self._invariant_engine = InvariantVerificationEngine()
        self._invariant_results_by_eval_id: dict[str, InvariantVerificationResult] = {}
        self._lock = threading.Lock()
        self._eval_latencies_ms: list[float] = []
        self._evaluator_durations_ms: dict[str, list[float]] = {}
        self._first_eval_ts: float | None = None
        self._last_eval_ts: float | None = None

    @property
    def deterministic_evaluators(self) -> list[BaseEvaluator]:
        """Return configured deterministic evaluators for reproducibility checks."""
        return [
            ev
            for ev in self._aggregator.evaluators
            if ev.source in {"rule_engine", "pii_detector"}
        ]

    def evaluate_conversation(self, conversation_id: str) -> EvaluationResult:
        """Evaluate a previously ingested conversation and store the result."""
        conversation = self._ingestion_service.get_conversation(conversation_id)
        if conversation is None:
            raise ConversationNotFoundError(
                f"Conversation '{conversation_id}' not found in ingestion store."
            )
        return self.evaluate_normalized(conversation)

    def evaluate_normalized(
        self, conversation: NormalizedConversation
    ) -> EvaluationResult:
        """Run the evaluation aggregator on a normalized conversation."""
        t0 = time.perf_counter()
        # Generate a fresh evaluation_id if this conversation was already evaluated
        with self._lock:
            already_evaluated = conversation.evaluation_id in self._results_by_id
        if already_evaluated:
            eval_conv = conversation.model_copy(
                update={"evaluation_id": str(uuid.uuid4())}
            )
        else:
            eval_conv = conversation

        result = self._aggregator.evaluate(eval_conv)
        inv_result = self._invariant_engine.verify(
            result,
            eval_conv,
            deterministic_evaluators=self.deterministic_evaluators,
        )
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
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        now_ts = time.perf_counter()
        with self._lock:
            self._results_by_id[result.evaluation_id] = result
            self._invariant_results_by_eval_id[result.evaluation_id] = inv_result
            self._history_by_conversation.setdefault(
                result.conversation_id, []
            ).append(result.evaluation_id)
            self._eval_latencies_ms.append(elapsed_ms)
            for src, status_item in result.evaluator_statuses.items():
                if status_item.status == "completed":
                    self._evaluator_durations_ms.setdefault(src, []).append(
                        status_item.duration_ms
                    )
            if self._first_eval_ts is None:
                self._first_eval_ts = now_ts
            self._last_eval_ts = now_ts

        logger.info(
            "Evaluation completed: evaluation_id=%s conversation_id=%s status=%s violations=%d",
            result.evaluation_id,
            result.conversation_id,
            result.evaluation_status,
            result.total_violations,
        )
        return result

    def _iter_conversations(
        self, conversation_ids: list[str]
    ) -> Iterator[tuple[str, NormalizedConversation | None]]:
        """Yield conversations one at a time to avoid buffering large batches."""
        for conv_id in conversation_ids:
            cleaned = conv_id.strip()
            yield cleaned, self._ingestion_service.get_conversation(cleaned)

    def evaluate_batch(
        self,
        conversation_ids: list[str],
        batch_size: int | None = None,
        max_workers: int | None = None,
    ) -> BatchEvaluationResponse:
        """Evaluate multiple previously ingested conversations with chunking and optional concurrency."""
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
            chunk_ids = conversation_ids[start : start + chunk_size]
            chunk_items = list(self._iter_conversations(chunk_ids))
            if workers > 1 and len(chunk_items) > 1:
                with ThreadPoolExecutor(max_workers=min(workers, len(chunk_items))) as pool:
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

    def get_evaluation(self, evaluation_id: str) -> EvaluationResult | None:
        """Retrieve a single evaluation result by evaluation_id."""
        return self._results_by_id.get(evaluation_id.strip())

    def get_invariant_result(
        self, evaluation_id: str
    ) -> InvariantVerificationResult | None:
        """Retrieve stored invariant verification result for an evaluation_id."""
        return self._invariant_results_by_eval_id.get(evaluation_id.strip())

    def store_invariant_result(
        self,
        evaluation_id: str,
        inv_result: InvariantVerificationResult,
    ) -> None:
        """Update stored invariant result and summary for an evaluation_id."""
        cleaned = evaluation_id.strip()
        self._invariant_results_by_eval_id[cleaned] = inv_result
        existing = self._results_by_id.get(cleaned)
        if existing is not None:
            self._results_by_id[cleaned] = existing.model_copy(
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

    def get_conversation_history(
        self, conversation_id: str
    ) -> list[EvaluationResult]:
        """Retrieve evaluation history for a conversation_id, newest first."""
        eval_ids = self._history_by_conversation.get(conversation_id.strip(), [])
        return [
            self._results_by_id[eid]
            for eid in reversed(eval_ids)
            if eid in self._results_by_id
        ]

    def get_performance_metrics(self) -> dict[str, object]:
        """Return actual runtime latency, throughput, and evaluator timing metrics."""
        with self._lock:
            latencies = sorted(self._eval_latencies_ms)
            evaluator_durations = {
                src: list(vals) for src, vals in self._evaluator_durations_ms.items()
            }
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

        return {
            "conversations_processed": total_processed,
            "avg_latency_ms": round(avg_ms, 3),
            "p50_latency_ms": round(_pct(latencies, 50.0), 3),
            "p95_latency_ms": round(_pct(latencies, 95.0), 3),
            "p99_latency_ms": round(_pct(latencies, 99.0), 3),
            "max_latency_ms": round(latencies[-1], 3) if latencies else 0.0,
            "throughput_conv_per_sec": round(throughput_cps, 3),
            "evaluator_avg_ms": evaluator_avg_ms,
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
