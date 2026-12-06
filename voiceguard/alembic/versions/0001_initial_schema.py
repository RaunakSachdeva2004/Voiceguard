"""Initial PostgreSQL schema for VoiceGuard Phase 6.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-06 00:00:00.000000
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agents",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "configuration",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agents")),
        sa.UniqueConstraint("agent_id", name=op.f("uq_agents_agent_id")),
    )
    op.create_index(op.f("ix_agents_agent_id"), "agents", ["agent_id"], unique=True)

    op.create_table(
        "conversations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.String(length=255), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "raw_data",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column(
            "normalized_data",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.agent_id"],
            name=op.f("fk_conversations_agent_id_agents"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_conversations")),
        sa.UniqueConstraint(
            "conversation_id", name=op.f("uq_conversations_conversation_id")
        ),
    )
    op.create_index(
        "ix_conversations_agent_timestamp",
        "conversations",
        ["agent_id", "timestamp"],
        unique=False,
    )
    op.create_index(
        op.f("ix_conversations_agent_id"), "conversations", ["agent_id"], unique=False
    )
    op.create_index(
        op.f("ix_conversations_conversation_id"),
        "conversations",
        ["conversation_id"],
        unique=True,
    )
    op.create_index(
        op.f("ix_conversations_created_at"),
        "conversations",
        ["created_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_conversations_timestamp"),
        "conversations",
        ["timestamp"],
        unique=False,
    )

    op.create_table(
        "evaluations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("evaluation_id", sa.String(length=128), nullable=False),
        sa.Column("conversation_id", sa.String(length=255), nullable=False),
        sa.Column("evaluation_status", sa.String(length=32), nullable=False),
        sa.Column("total_violations", sa.Integer(), nullable=False),
        sa.Column("critical_count", sa.Integer(), nullable=False),
        sa.Column("high_count", sa.Integer(), nullable=False),
        sa.Column("medium_count", sa.Integer(), nullable=False),
        sa.Column("low_count", sa.Integer(), nullable=False),
        sa.Column("informational_count", sa.Integer(), nullable=False),
        sa.Column("raw_finding_count", sa.Integer(), nullable=False),
        sa.Column("unique_incident_count", sa.Integer(), nullable=False),
        sa.Column(
            "evaluator_statuses",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["conversations.conversation_id"],
            name=op.f("fk_evaluations_conversation_id_conversations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_evaluations")),
        sa.UniqueConstraint(
            "evaluation_id", name=op.f("uq_evaluations_evaluation_id")
        ),
    )
    op.create_index(
        "ix_evaluations_conv_evaluated_at",
        "evaluations",
        ["conversation_id", "evaluated_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evaluations_conversation_id"),
        "evaluations",
        ["conversation_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evaluations_evaluated_at"),
        "evaluations",
        ["evaluated_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evaluations_evaluation_id"),
        "evaluations",
        ["evaluation_id"],
        unique=True,
    )
    op.create_index(
        op.f("ix_evaluations_evaluation_status"),
        "evaluations",
        ["evaluation_status"],
        unique=False,
    )

    op.create_table(
        "findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", sa.String(length=128), nullable=False),
        sa.Column("evaluation_id", sa.String(length=128), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("category", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("message_index", sa.Integer(), nullable=True),
        sa.Column("recommended_action", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evaluation_id"],
            ["evaluations.evaluation_id"],
            name=op.f("fk_findings_evaluation_id_evaluations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
        sa.UniqueConstraint("finding_id", name=op.f("uq_findings_finding_id")),
    )
    op.create_index(
        op.f("ix_findings_category"), "findings", ["category"], unique=False
    )
    op.create_index(
        op.f("ix_findings_evaluation_id"), "findings", ["evaluation_id"], unique=False
    )
    op.create_index(
        op.f("ix_findings_finding_id"), "findings", ["finding_id"], unique=True
    )
    op.create_index(
        op.f("ix_findings_rule_id"), "findings", ["rule_id"], unique=False
    )
    op.create_index(
        op.f("ix_findings_severity"), "findings", ["severity"], unique=False
    )
    op.create_index(op.f("ix_findings_source"), "findings", ["source"], unique=False)

    op.create_table(
        "unique_incidents",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("evaluation_id", sa.String(length=128), nullable=False),
        sa.Column("category", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("evidence_reference", sa.Text(), nullable=False),
        sa.Column(
            "corroborating_sources",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evaluation_id"],
            ["evaluations.evaluation_id"],
            name=op.f("fk_unique_incidents_evaluation_id_evaluations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_unique_incidents")),
        sa.UniqueConstraint(
            "incident_id", name=op.f("uq_unique_incidents_incident_id")
        ),
    )
    op.create_index(
        op.f("ix_unique_incidents_category"),
        "unique_incidents",
        ["category"],
        unique=False,
    )
    op.create_index(
        op.f("ix_unique_incidents_evaluation_id"),
        "unique_incidents",
        ["evaluation_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_unique_incidents_incident_id"),
        "unique_incidents",
        ["incident_id"],
        unique=True,
    )
    op.create_index(
        op.f("ix_unique_incidents_severity"),
        "unique_incidents",
        ["severity"],
        unique=False,
    )

    op.create_table(
        "invariant_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("evaluation_id", sa.String(length=128), nullable=False),
        sa.Column("invariant_id", sa.String(length=64), nullable=False),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column("evidence_reference", sa.Text(), nullable=False),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evaluation_id"],
            ["evaluations.evaluation_id"],
            name=op.f("fk_invariant_results_evaluation_id_evaluations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_invariant_results")),
        sa.UniqueConstraint(
            "evaluation_id",
            "invariant_id",
            name="uq_invariant_results_eval_inv",
        ),
    )
    op.create_index(
        op.f("ix_invariant_results_evaluation_id"),
        "invariant_results",
        ["evaluation_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_invariant_results_invariant_id"),
        "invariant_results",
        ["invariant_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_invariant_results_verification_status"),
        "invariant_results",
        ["verification_status"],
        unique=False,
    )
    op.create_index(
        op.f("ix_invariant_results_verified_at"),
        "invariant_results",
        ["verified_at"],
        unique=False,
    )

    op.create_table(
        "audit_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("audit_id", sa.String(length=128), nullable=False),
        sa.Column("evaluation_id", sa.String(length=128), nullable=False),
        sa.Column("conversation_id", sa.String(length=255), nullable=False),
        sa.Column("invariant_id", sa.String(length=64), nullable=False),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column(
            "evaluator_sources",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("evidence_reference", sa.Text(), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evaluation_id"],
            ["evaluations.evaluation_id"],
            name=op.f("fk_audit_records_evaluation_id_evaluations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_records")),
        sa.UniqueConstraint("audit_id", name=op.f("uq_audit_records_audit_id")),
    )
    op.create_index(
        "ix_audit_records_conv_timestamp",
        "audit_records",
        ["conversation_id", "timestamp"],
        unique=False,
    )
    op.create_index(
        op.f("ix_audit_records_audit_id"),
        "audit_records",
        ["audit_id"],
        unique=True,
    )
    op.create_index(
        op.f("ix_audit_records_conversation_id"),
        "audit_records",
        ["conversation_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_audit_records_evaluation_id"),
        "audit_records",
        ["evaluation_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_audit_records_invariant_id"),
        "audit_records",
        ["invariant_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_audit_records_timestamp"),
        "audit_records",
        ["timestamp"],
        unique=False,
    )
    op.create_index(
        op.f("ix_audit_records_verification_status"),
        "audit_records",
        ["verification_status"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("audit_records")
    op.drop_table("invariant_results")
    op.drop_table("unique_incidents")
    op.drop_table("findings")
    op.drop_table("evaluations")
    op.drop_table("conversations")
    op.drop_table("agents")
