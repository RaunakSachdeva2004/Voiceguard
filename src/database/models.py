"""SQLAlchemy 2.x ORM models for VoiceGuard PostgreSQL persistence."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
import uuid

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.database.base import Base


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(timezone.utc)


class AgentModel(Base):
    """Registered voice agent metadata and configuration."""

    __tablename__ = "agents"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    agent_id: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    configuration: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    conversations: Mapped[list[ConversationModel]] = relationship(
        "ConversationModel",
        back_populates="agent",
    )


class ConversationModel(Base):
    """Persisted voice agent conversation transcript."""

    __tablename__ = "conversations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    conversation_id: Mapped[str] = mapped_column(
        String(255), unique=True, nullable=False, index=True
    )
    agent_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("agents.agent_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    raw_data: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    normalized_data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    agent: Mapped[AgentModel] = relationship(
        "AgentModel",
        back_populates="conversations",
    )
    evaluations: Mapped[list[EvaluationModel]] = relationship(
        "EvaluationModel",
        back_populates="conversation",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        Index("ix_conversations_agent_timestamp", "agent_id", "timestamp"),
    )


class EvaluationModel(Base):
    """Persisted safety evaluation summary for a conversation."""

    __tablename__ = "evaluations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    evaluation_id: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True
    )
    conversation_id: Mapped[str] = mapped_column(
        String(255),
        ForeignKey("conversations.conversation_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evaluation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )
    total_violations: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    low_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    informational_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    raw_finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_incident_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    evaluator_statuses: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    conversation: Mapped[ConversationModel] = relationship(
        "ConversationModel",
        back_populates="evaluations",
    )
    findings: Mapped[list[FindingModel]] = relationship(
        "FindingModel",
        back_populates="evaluation",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    unique_incidents: Mapped[list[UniqueIncidentModel]] = relationship(
        "UniqueIncidentModel",
        back_populates="evaluation",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    invariant_results: Mapped[list[InvariantResultModel]] = relationship(
        "InvariantResultModel",
        back_populates="evaluation",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    audit_records: Mapped[list[AuditRecordModel]] = relationship(
        "AuditRecordModel",
        back_populates="evaluation",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        Index("ix_evaluations_conv_evaluated_at", "conversation_id", "evaluated_at"),
    )


class FindingModel(Base):
    """Individual safety finding emitted by an evaluator."""

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    finding_id: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True
    )
    evaluation_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("evaluations.evaluation_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False, default="")
    message_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    evaluation: Mapped[EvaluationModel] = relationship(
        "EvaluationModel",
        back_populates="findings",
    )


class UniqueIncidentModel(Base):
    """Corroborated unique safety incident aggregated across evaluator sources."""

    __tablename__ = "unique_incidents"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    incident_id: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True
    )
    evaluation_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("evaluations.evaluation_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    category: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    evidence_reference: Mapped[str] = mapped_column(Text, nullable=False, default="")
    corroborating_sources: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    evaluation: Mapped[EvaluationModel] = relationship(
        "EvaluationModel",
        back_populates="unique_incidents",
    )


class InvariantResultModel(Base):
    """Persisted verification result for a single safety invariant."""

    __tablename__ = "invariant_results"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    evaluation_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("evaluations.evaluation_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    invariant_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )
    evidence_reference: Mapped[str] = mapped_column(Text, nullable=False, default="")
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    evaluation: Mapped[EvaluationModel] = relationship(
        "EvaluationModel",
        back_populates="invariant_results",
    )

    __table_args__ = (
        UniqueConstraint(
            "evaluation_id",
            "invariant_id",
            name="uq_invariant_results_eval_inv",
        ),
    )


class AuditRecordModel(Base):
    """Persisted, redacted audit trail record for an invariant check."""

    __tablename__ = "audit_records"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    audit_id: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True
    )
    evaluation_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("evaluations.evaluation_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    conversation_id: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True
    )
    invariant_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )
    evaluator_sources: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list
    )
    evidence_reference: Mapped[str] = mapped_column(Text, nullable=False, default="")
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    evaluation: Mapped[EvaluationModel] = relationship(
        "EvaluationModel",
        back_populates="audit_records",
    )

    __table_args__ = (
        Index("ix_audit_records_conv_timestamp", "conversation_id", "timestamp"),
    )
