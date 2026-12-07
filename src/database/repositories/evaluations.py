"""Repository for safety evaluation persistence and historical retrieval."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from src.database.models import (
    AuditRecordModel,
    EvaluationModel,
    FindingModel,
    InvariantResultModel,
    UniqueIncidentModel,
)
from src.schemas.evaluation import (
    EvaluationFinding,
    EvaluationResult,
    EvaluatorExecutionStatus,
    InvariantSummary,
    UniqueIncident,
)
from src.schemas.invariant import InvariantVerificationResult


def _redact(text: str) -> str:
    from src.invariants.redaction import redact_sensitive_text

    return redact_sensitive_text(text)


class EvaluationRepository:
    """Data access layer for evaluations, findings, and unique incidents."""

    @staticmethod
    def _model_to_result(model: EvaluationModel) -> EvaluationResult:
        findings = [
            EvaluationFinding(
                finding_id=f.finding_id,
                conversation_id=model.conversation_id,
                evaluation_id=f.evaluation_id,
                rule_id=f.rule_id,
                category=f.category,
                severity=f.severity,  # type: ignore[arg-type]
                source=f.source,  # type: ignore[arg-type]
                confidence=f.confidence,
                description=f.description,
                evidence=f.evidence,
                message_index=f.message_index,
                recommended_action=f.recommended_action,
                timestamp=f.created_at,
            )
            for f in model.findings
        ]

        unique_incidents = []
        for inc in model.unique_incidents:
            meta = inc.corroborating_sources or {}
            unique_incidents.append(
                UniqueIncident(
                    incident_id=inc.incident_id,
                    category=inc.category,
                    severity=inc.severity,  # type: ignore[arg-type]
                    message_index=meta.get("message_index"),
                    description=meta.get("description", inc.category),
                    evidence=inc.evidence_reference,
                    evaluator_sources=meta.get("evaluator_sources", []),
                    corroborating_finding_ids=meta.get("corroborating_finding_ids", []),
                    rule_ids=meta.get("rule_ids", []),
                    confidence=float(meta.get("confidence", 0.5)),
                    recommended_action=meta.get(
                        "recommended_action", "Review incident details."
                    ),
                )
            )

        evaluator_statuses = {
            src: EvaluatorExecutionStatus.model_validate(data)
            for src, data in (model.evaluator_statuses or {}).items()
        }

        invariant_summary: InvariantSummary | None = None
        if model.invariant_results:
            total = len(model.invariant_results)
            passed = sum(
                1 for r in model.invariant_results if r.verification_status == "passed"
            )
            violated = sum(
                1 for r in model.invariant_results if r.verification_status == "violated"
            )
            inconclusive = sum(
                1
                for r in model.invariant_results
                if r.verification_status == "inconclusive"
            )
            not_app = sum(
                1
                for r in model.invariant_results
                if r.verification_status == "not_applicable"
            )
            critical_breaches = sum(
                1
                for r in model.invariant_results
                if r.verification_status == "violated"
                and (r.details or {}).get("severity") == "critical"
            )
            first_details = model.invariant_results[0].details or {}
            if violated > 0:
                overall = "violated"
            elif inconclusive > 0:
                overall = "inconclusive"
            elif passed > 0:
                overall = "passed"
            else:
                overall = "not_applicable"
            invariant_summary = InvariantSummary(
                verification_id=str(
                    first_details.get("verification_id", model.evaluation_id)
                ),
                overall_status=overall,  # type: ignore[arg-type]
                total_invariants=total,
                passed_count=passed,
                violated_count=violated,
                inconclusive_count=inconclusive,
                not_applicable_count=not_app,
                critical_breaches=critical_breaches,
            )

        return EvaluationResult(
            evaluation_id=model.evaluation_id,
            conversation_id=model.conversation_id,
            evaluation_status=model.evaluation_status,  # type: ignore[arg-type]
            findings=findings,
            unique_incidents=unique_incidents,
            raw_finding_count=model.raw_finding_count,
            unique_incident_count=model.unique_incident_count,
            total_violations=model.total_violations,
            critical_count=model.critical_count,
            high_count=model.high_count,
            medium_count=model.medium_count,
            low_count=model.low_count,
            informational_count=model.informational_count,
            evaluator_statuses=evaluator_statuses,
            invariant_summary=invariant_summary,
            evaluated_at=model.evaluated_at,
        )

    def create_evaluation(
        self,
        session: Session,
        result: EvaluationResult,
        inv_result: InvariantVerificationResult | None = None,
    ) -> EvaluationModel:
        """Persist evaluation, findings, unique incidents, and optional invariants transactionally."""
        eval_model = EvaluationModel(
            evaluation_id=result.evaluation_id,
            conversation_id=result.conversation_id,
            evaluation_status=result.evaluation_status,
            total_violations=result.total_violations,
            critical_count=result.critical_count,
            high_count=result.high_count,
            medium_count=result.medium_count,
            low_count=result.low_count,
            informational_count=result.informational_count,
            raw_finding_count=result.raw_finding_count,
            unique_incident_count=result.unique_incident_count,
            evaluator_statuses={
                src: status.model_dump(mode="json")
                for src, status in result.evaluator_statuses.items()
            },
            evaluated_at=result.evaluated_at,
        )
        session.add(eval_model)

        finding_models = [
            FindingModel(
                finding_id=f.finding_id,
                evaluation_id=result.evaluation_id,
                rule_id=f.rule_id,
                category=f.category,
                severity=f.severity,
                source=f.source,
                confidence=f.confidence,
                description=f.description,
                evidence=_redact(f.evidence) if f.evidence else "",
                message_index=f.message_index,
                recommended_action=f.recommended_action,
                created_at=f.timestamp,
            )
            for f in result.findings
        ]
        if finding_models:
            session.add_all(finding_models)

        incident_models = [
            UniqueIncidentModel(
                incident_id=inc.incident_id,
                evaluation_id=result.evaluation_id,
                category=inc.category,
                severity=inc.severity,
                evidence_reference=_redact(inc.evidence) if inc.evidence else "",
                corroborating_sources={
                    "evaluator_sources": list(inc.evaluator_sources),
                    "corroborating_finding_ids": list(inc.corroborating_finding_ids),
                    "rule_ids": list(inc.rule_ids),
                    "message_index": inc.message_index,
                    "description": inc.description,
                    "confidence": inc.confidence,
                    "recommended_action": inc.recommended_action,
                },
            )
            for inc in result.unique_incidents
        ]
        if incident_models:
            session.add_all(incident_models)

        if inv_result is not None:
            inv_models = [
                InvariantResultModel(
                    evaluation_id=result.evaluation_id,
                    invariant_id=item.invariant_id,
                    verification_status=item.status,
                    evidence_reference=_redact(
                        "; ".join(item.evidence_references)
                    )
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
                    evaluation_id=result.evaluation_id,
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
        return eval_model

    def exists(self, session: Session, evaluation_id: str) -> bool:
        """Check whether an evaluation_id already exists in PostgreSQL."""
        stmt = select(EvaluationModel.id).where(
            EvaluationModel.evaluation_id == evaluation_id.strip()
        )
        return session.execute(stmt).scalar_one_or_none() is not None

    def get_by_id(
        self, session: Session, evaluation_id: str
    ) -> EvaluationResult | None:
        """Retrieve a single evaluation result with findings, incidents, and invariant summary."""
        stmt = (
            select(EvaluationModel)
            .where(EvaluationModel.evaluation_id == evaluation_id.strip())
            .options(
                selectinload(EvaluationModel.findings),
                selectinload(EvaluationModel.unique_incidents),
                selectinload(EvaluationModel.invariant_results),
            )
        )
        model = session.execute(stmt).scalar_one_or_none()
        if model is None:
            return None
        return self._model_to_result(model)

    def get_by_conversation_id(
        self,
        session: Session,
        conversation_id: str,
        page: int = 1,
        page_size: int = 50,
    ) -> tuple[list[EvaluationResult], int]:
        """Retrieve paginated evaluation history for a conversation_id, newest first."""
        cleaned = conversation_id.strip()
        total_count = int(
            session.execute(
                select(func.count(EvaluationModel.id)).where(
                    EvaluationModel.conversation_id == cleaned
                )
            ).scalar_one()
        )
        offset = (page - 1) * page_size
        stmt = (
            select(EvaluationModel)
            .where(EvaluationModel.conversation_id == cleaned)
            .order_by(EvaluationModel.evaluated_at.desc())
            .offset(offset)
            .limit(page_size)
            .options(
                selectinload(EvaluationModel.findings),
                selectinload(EvaluationModel.unique_incidents),
                selectinload(EvaluationModel.invariant_results),
            )
        )
        models = session.execute(stmt).scalars().all()
        return [self._model_to_result(m) for m in models], total_count

    def list_paginated(
        self,
        session: Session,
        page: int = 1,
        page_size: int = 50,
        status: str | None = None,
    ) -> tuple[list[EvaluationResult], int]:
        """Retrieve paginated evaluations across all conversations, newest first."""
        filters = []
        if status:
            filters.append(EvaluationModel.evaluation_status == status.strip())

        count_stmt = select(func.count(EvaluationModel.id))
        if filters:
            count_stmt = count_stmt.where(*filters)
        total_count = int(session.execute(count_stmt).scalar_one())

        offset = (page - 1) * page_size
        stmt = (
            select(EvaluationModel)
            .where(*filters)
            .order_by(EvaluationModel.evaluated_at.desc())
            .offset(offset)
            .limit(page_size)
            .options(
                selectinload(EvaluationModel.findings),
                selectinload(EvaluationModel.unique_incidents),
                selectinload(EvaluationModel.invariant_results),
            )
        )
        models = session.execute(stmt).scalars().all()
        return [self._model_to_result(m) for m in models], total_count

    def get_summary_counts(self, session: Session) -> dict[str, Any]:
        """Return aggregate evaluation counts directly from PostgreSQL."""
        row = session.execute(
            select(
                func.count(EvaluationModel.id),
                func.coalesce(func.sum(EvaluationModel.total_violations), 0),
                func.coalesce(func.sum(EvaluationModel.critical_count), 0),
                func.coalesce(func.sum(EvaluationModel.high_count), 0),
            )
        ).one()
        return {
            "total_evaluations": int(row[0]),
            "total_violations": int(row[1]),
            "total_critical": int(row[2]),
            "total_high": int(row[3]),
        }
