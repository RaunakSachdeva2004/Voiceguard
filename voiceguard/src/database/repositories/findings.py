"""Repository for querying safety findings and unique incidents."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from src.database.models import EvaluationModel, FindingModel, UniqueIncidentModel
from src.schemas.evaluation import EvaluationFinding, UniqueIncident


class FindingRepository:
    """Data access layer for individual findings and corroborated unique incidents."""

    @staticmethod
    def _finding_to_schema(
        model: FindingModel, conversation_id: str
    ) -> EvaluationFinding:
        return EvaluationFinding(
            finding_id=model.finding_id,
            conversation_id=conversation_id,
            evaluation_id=model.evaluation_id,
            rule_id=model.rule_id,
            category=model.category,
            severity=model.severity,  # type: ignore[arg-type]
            source=model.source,  # type: ignore[arg-type]
            confidence=model.confidence,
            description=model.description,
            evidence=model.evidence,
            message_index=model.message_index,
            recommended_action=model.recommended_action,
            timestamp=model.created_at,
        )

    def list_paginated(
        self,
        session: Session,
        page: int = 1,
        page_size: int = 50,
        evaluation_id: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        source: str | None = None,
    ) -> tuple[list[EvaluationFinding], int]:
        """List findings with optional filters and SQL-level pagination."""
        filters = []
        if evaluation_id:
            filters.append(FindingModel.evaluation_id == evaluation_id.strip())
        if severity:
            filters.append(FindingModel.severity == severity.strip())
        if category:
            filters.append(FindingModel.category == category.strip())
        if source:
            filters.append(FindingModel.source == source.strip())

        count_stmt = select(func.count(FindingModel.id)).where(*filters)
        total_count = int(session.execute(count_stmt).scalar_one())

        offset = (page - 1) * page_size
        stmt = (
            select(FindingModel, EvaluationModel.conversation_id)
            .join(
                EvaluationModel,
                FindingModel.evaluation_id == EvaluationModel.evaluation_id,
            )
            .where(*filters)
            .order_by(FindingModel.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
        rows = session.execute(stmt).all()
        items = [self._finding_to_schema(f, conv_id) for f, conv_id in rows]
        return items, total_count

    def list_unique_incidents(
        self,
        session: Session,
        evaluation_id: str,
        page: int = 1,
        page_size: int = 50,
    ) -> tuple[list[UniqueIncident], int]:
        """List corroborated unique incidents for a given evaluation_id."""
        cleaned = evaluation_id.strip()
        total_count = int(
            session.execute(
                select(func.count(UniqueIncidentModel.id)).where(
                    UniqueIncidentModel.evaluation_id == cleaned
                )
            ).scalar_one()
        )
        offset = (page - 1) * page_size
        stmt = (
            select(UniqueIncidentModel)
            .where(UniqueIncidentModel.evaluation_id == cleaned)
            .order_by(UniqueIncidentModel.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
        models = session.execute(stmt).scalars().all()
        items = []
        for inc in models:
            meta = inc.corroborating_sources or {}
            items.append(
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
        return items, total_count
