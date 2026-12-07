"""Pydantic models for invariant verification, audit records, and health reporting."""

from datetime import datetime, timezone
from typing import Any, Literal
import uuid

from pydantic import BaseModel, Field

from src.schemas.evaluation import EvaluatorExecutionStatus, EvaluatorHealthItem

InvariantStatus = Literal["passed", "violated", "inconclusive", "not_applicable"]
InvariantSeverity = Literal["critical", "high", "medium", "low"]


class InvariantMetadata(BaseModel):
    """Public metadata describing a registered safety invariant."""

    invariant_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: InvariantSeverity
    enabled: bool = True
    failure_message: str = Field(min_length=1)


class InvariantCheckResult(BaseModel):
    """Structured outcome for a single invariant verification check."""

    invariant_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: InvariantSeverity
    status: InvariantStatus
    message: str = Field(min_length=1)
    evaluator_sources: list[str] = Field(default_factory=list)
    evidence_references: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class AuditRecord(BaseModel):
    """Structured, redacted audit trail record for an invariant check."""

    audit_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    conversation_id: str = Field(min_length=1)
    evaluation_id: str = Field(min_length=1)
    invariant_id: str = Field(min_length=1)
    verification_status: InvariantStatus
    evaluator_sources: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    evidence_reference: str = Field(default="")


class InvariantVerificationResult(BaseModel):
    """Complete invariant verification report for an evaluation."""

    verification_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    evaluation_id: str = Field(min_length=1)
    conversation_id: str = Field(min_length=1)
    overall_status: InvariantStatus
    total_invariants: int = Field(ge=0)
    passed_count: int = Field(ge=0)
    violated_count: int = Field(ge=0)
    inconclusive_count: int = Field(ge=0)
    not_applicable_count: int = Field(ge=0)
    critical_breaches: int = Field(ge=0)
    findings: list[InvariantCheckResult] = Field(default_factory=list)
    audit_records: list[AuditRecord] = Field(default_factory=list)
    evaluator_statuses: dict[str, EvaluatorExecutionStatus] = Field(default_factory=dict)
    verified_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    storage_mode: str = "in_memory"


class InvariantHealthResponse(BaseModel):
    """Health and readiness report for the invariant verification subsystem."""

    status: Literal["healthy", "degraded"]
    registered_invariants: int = Field(ge=0)
    enabled_invariants: int = Field(ge=0)
    invariants: list[InvariantMetadata] = Field(default_factory=list)
    evaluators: dict[str, EvaluatorHealthItem] = Field(default_factory=dict)
    storage_mode: str = "in_memory"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
