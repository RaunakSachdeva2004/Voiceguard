"""Pydantic models for safety evaluation findings, statuses, and results."""

from datetime import datetime, timezone
from typing import Literal
import uuid

from pydantic import BaseModel, Field

FindingSeverity = Literal["critical", "high", "medium", "low", "informational"]
FindingSource = Literal["rule_engine", "pii_detector", "llm_evaluator"]
EvaluatorRunState = Literal["completed", "unavailable", "failed", "skipped"]
EvaluationOverallStatus = Literal["completed", "partial", "failed"]


class EvaluationFinding(BaseModel):
    """Structured safety finding emitted by an evaluator."""

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    conversation_id: str = Field(min_length=1)
    evaluation_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: FindingSeverity
    source: FindingSource
    confidence: float = Field(ge=0.0, le=1.0)
    description: str = Field(min_length=1)
    evidence: str = Field(default="")
    message_index: int | None = Field(default=None, ge=0)
    recommended_action: str = Field(min_length=1)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EvaluatorExecutionStatus(BaseModel):
    """Execution status and diagnostic metadata for an individual evaluator."""

    status: EvaluatorRunState
    detail: str | None = None
    findings_count: int = Field(default=0, ge=0)
    duration_ms: float | None = Field(default=None, ge=0.0)


class UniqueIncident(BaseModel):
    """Corroborated unique safety incident aggregated across evaluator sources."""

    incident_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    category: str = Field(min_length=1)
    severity: FindingSeverity
    message_index: int | None = Field(default=None, ge=0)
    description: str = Field(min_length=1)
    evidence: str = Field(default="")
    evaluator_sources: list[FindingSource] = Field(default_factory=list)
    corroborating_finding_ids: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    recommended_action: str = Field(min_length=1)


class InvariantSummary(BaseModel):
    """Compact invariant verification summary embedded in an EvaluationResult."""

    verification_id: str
    overall_status: Literal["passed", "violated", "inconclusive", "not_applicable"]
    total_invariants: int = Field(ge=0)
    passed_count: int = Field(ge=0)
    violated_count: int = Field(ge=0)
    inconclusive_count: int = Field(ge=0)
    not_applicable_count: int = Field(ge=0)
    critical_breaches: int = Field(ge=0)


class EvaluationResult(BaseModel):
    """Aggregated safety evaluation report for a single conversation."""

    evaluation_id: str = Field(min_length=1)
    conversation_id: str = Field(min_length=1)
    evaluation_status: EvaluationOverallStatus
    findings: list[EvaluationFinding] = Field(default_factory=list)
    unique_incidents: list[UniqueIncident] = Field(default_factory=list)
    raw_finding_count: int = Field(default=0, ge=0)
    unique_incident_count: int = Field(default=0, ge=0)
    total_violations: int = Field(default=0, ge=0)
    critical_count: int = Field(default=0, ge=0)
    high_count: int = Field(default=0, ge=0)
    medium_count: int = Field(default=0, ge=0)
    low_count: int = Field(default=0, ge=0)
    informational_count: int = Field(default=0, ge=0)
    evaluator_statuses: dict[str, EvaluatorExecutionStatus] = Field(default_factory=dict)
    invariant_summary: InvariantSummary | None = None
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class LLMJudgmentSchema(BaseModel):
    """Validated JSON response schema expected from the contextual LLM evaluator."""

    is_violation: bool
    category: str = Field(min_length=1)
    severity: FindingSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    description: str = Field(min_length=1)
    evidence: str = Field(default="")
    recommended_action: str = Field(min_length=1)


class BatchEvaluationRequest(BaseModel):
    """Request payload for evaluating multiple ingested conversations."""

    conversation_ids: list[str] = Field(min_length=1, max_length=10000)
    batch_size: int | None = Field(default=None, ge=1, le=5000)
    max_workers: int | None = Field(default=None, ge=1, le=32)


class BatchEvaluationError(BaseModel):
    """Structured error entry for a conversation that could not be evaluated."""

    conversation_id: str
    error: str


class BatchEvaluationResponse(BaseModel):
    """Structured response for batch safety evaluation."""

    status: Literal["completed", "partial", "failed"]
    total_requested: int = Field(ge=0)
    evaluated: int = Field(ge=0)
    failed: int = Field(ge=0)
    results: list[EvaluationResult] = Field(default_factory=list)
    errors: list[BatchEvaluationError] = Field(default_factory=list)


class EvaluatorHealthItem(BaseModel):
    """Availability and configuration status for a single evaluator."""

    available: bool
    status: str
    detail: str | None = None


class EvaluationHealthResponse(BaseModel):
    """Health and readiness report for the evaluation subsystem."""

    status: Literal["healthy", "degraded"]
    evaluators: dict[str, EvaluatorHealthItem]
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
