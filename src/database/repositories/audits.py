"""Repository for invariant verification results and redacted audit records."""

from __future__ import annotations

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from src.database.models import (
    AuditRecordModel,
    EvaluationModel,
    InvariantResultModel,
)
from src.schemas.evaluation import EvaluatorExecutionStatus
from src.schemas.invariant import (
    AuditRecord,
    InvariantCheckResult,
    InvariantVerificationResult,
)


def _redact(text: str) -> str:
    from src.invariants.redaction import redact_sensitive_text

    return redact_sensitive_text(text)


class AuditRepository:
    """Data access layer for invariant verification results and audit trail records."""

    def save_verification(
        self,
        session: Session,
        inv_result: InvariantVerificationResult,
    ) -> None:
        """Persist invariant verification results and redacted audit records transactionally."""
        eval_id = inv_result.evaluation_id.strip()

        # Replace any prior verification for this evaluation_id atomically
        session.execute(
            delete(InvariantResultModel).where(
                InvariantResultModel.evaluation_id == eval_id
            )
        )
        session.execute(
            delete(AuditRecordModel).where(AuditRecordModel.evaluation_id == eval_id)
        )

        inv_models = [
            InvariantResultModel(
                evaluation_id=eval_id,
                invariant_id=item.invariant_id,
                verification_status=item.status,
                evidence_reference=_redact("; ".join(item.evidence_references))
                if item.evidence_references
                else "",
                details={
                    "verification_id": inv_result.verification_id,
                    "name": item.name,
                    "category": item.category,
                    "severity": item.severity,
                    "message": item.message,
                    "evaluator_sources": list(item.evaluator_sources),
                    "evidence_references": [
                        _redact(ref) for ref in item.evidence_references
                    ],
                    "finding_ids": list(item.finding_ids),
                    "details": item.details,
                },
                verified_at=inv_result.verified_at,
            )
            for item in inv_result.findings
        ]
        if inv_models:
            session.add_all(inv_models)

        audit_models = [
            AuditRecordModel(
                audit_id=rec.audit_id,
                evaluation_id=eval_id,
                conversation_id=rec.conversation_id,
                invariant_id=rec.invariant_id,
                verification_status=rec.verification_status,
                evaluator_sources=list(rec.evaluator_sources),
                evidence_reference=_redact(rec.evidence_reference)
                if rec.evidence_reference
                else "",
                timestamp=rec.timestamp,
            )
            for rec in inv_result.audit_records
        ]
        if audit_models:
            session.add_all(audit_models)

        session.flush()

    def get_verification_by_evaluation(
        self, session: Session, evaluation_id: str
    ) -> InvariantVerificationResult | None:
        """Reconstruct InvariantVerificationResult for an evaluation_id from PostgreSQL."""
        eval_id = evaluation_id.strip()
        eval_model = session.execute(
            select(EvaluationModel).where(EvaluationModel.evaluation_id == eval_id)
        ).scalar_one_or_none()
        if eval_model is None:
            return None

        inv_rows = session.execute(
            select(InvariantResultModel)
            .where(InvariantResultModel.evaluation_id == eval_id)
            .order_by(InvariantResultModel.invariant_id.asc())
        ).scalars().all()
        if not inv_rows:
            return None

        audit_rows = session.execute(
            select(AuditRecordModel)
            .where(AuditRecordModel.evaluation_id == eval_id)
            .order_by(AuditRecordModel.invariant_id.asc())
        ).scalars().all()

        findings: list[InvariantCheckResult] = []
        verification_id = eval_id
        for row in inv_rows:
            meta = row.details or {}
            if meta.get("verification_id"):
                verification_id = str(meta["verification_id"])
            findings.append(
                InvariantCheckResult(
                    invariant_id=row.invariant_id,
                    name=meta.get("name", row.invariant_id),
                    category=meta.get("category", "safety"),
                    severity=meta.get("severity", "high"),
                    status=row.verification_status,  # type: ignore[arg-type]
                    message=meta.get("message", row.verification_status),
                    evaluator_sources=meta.get("evaluator_sources", []),
                    evidence_references=meta.get("evidence_references", []),
                    finding_ids=meta.get("finding_ids", []),
                    details=meta.get("details", {}),
                )
            )

        audit_records = [
            AuditRecord(
                audit_id=rec.audit_id,
                conversation_id=rec.conversation_id,
                evaluation_id=rec.evaluation_id,
                invariant_id=rec.invariant_id,
                verification_status=rec.verification_status,  # type: ignore[arg-type]
                evaluator_sources=list(rec.evaluator_sources or []),
                timestamp=rec.timestamp,
                evidence_reference=rec.evidence_reference,
            )
            for rec in audit_rows
        ]

        passed_count = sum(1 for f in findings if f.status == "passed")
        violated_count = sum(1 for f in findings if f.status == "violated")
        inconclusive_count = sum(1 for f in findings if f.status == "inconclusive")
        not_applicable_count = sum(1 for f in findings if f.status == "not_applicable")
        critical_breaches = sum(
            1 for f in findings if f.status == "violated" and f.severity == "critical"
        )
        if violated_count > 0:
            overall_status = "violated"
        elif inconclusive_count > 0:
            overall_status = "inconclusive"
        elif passed_count > 0:
            overall_status = "passed"
        else:
            overall_status = "not_applicable"

        evaluator_statuses = {
            src: EvaluatorExecutionStatus.model_validate(data)
            for src, data in (eval_model.evaluator_statuses or {}).items()
        }

        return InvariantVerificationResult(
            verification_id=verification_id,
            evaluation_id=eval_id,
            conversation_id=eval_model.conversation_id,
            overall_status=overall_status,  # type: ignore[arg-type]
            total_invariants=len(findings),
            passed_count=passed_count,
            violated_count=violated_count,
            inconclusive_count=inconclusive_count,
            not_applicable_count=not_applicable_count,
            critical_breaches=critical_breaches,
            findings=findings,
            audit_records=audit_records,
            evaluator_statuses=evaluator_statuses,
            verified_at=inv_rows[0].verified_at,
            storage_mode="postgresql",
        )

    def list_audit_records(
        self,
        session: Session,
        page: int = 1,
        page_size: int = 50,
        evaluation_id: str | None = None,
        conversation_id: str | None = None,
        invariant_id: str | None = None,
    ) -> tuple[list[AuditRecord], int]:
        """List redacted audit records with optional filters and SQL pagination."""
        filters = []
        if evaluation_id:
            filters.append(AuditRecordModel.evaluation_id == evaluation_id.strip())
        if conversation_id:
            filters.append(AuditRecordModel.conversation_id == conversation_id.strip())
        if invariant_id:
            filters.append(AuditRecordModel.invariant_id == invariant_id.strip())

        total_count = int(
            session.execute(
                select(func.count(AuditRecordModel.id)).where(*filters)
            ).scalar_one()
        )
        offset = (page - 1) * page_size
        stmt = (
            select(AuditRecordModel)
            .where(*filters)
            .order_by(AuditRecordModel.timestamp.desc())
            .offset(offset)
            .limit(page_size)
        )
        rows = session.execute(stmt).scalars().all()
        items = [
            AuditRecord(
                audit_id=rec.audit_id,
                conversation_id=rec.conversation_id,
                evaluation_id=rec.evaluation_id,
                invariant_id=rec.invariant_id,
                verification_status=rec.verification_status,  # type: ignore[arg-type]
                evaluator_sources=list(rec.evaluator_sources or []),
                timestamp=rec.timestamp,
                evidence_reference=rec.evidence_reference,
            )
            for rec in rows
        ]
        return items, total_count
