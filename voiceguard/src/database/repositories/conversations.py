"""Repository for agents and conversations persistence in PostgreSQL."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from src.database.models import AgentModel, ConversationModel
from src.schemas.conversation import (
    AcceptedConversationSummary,
    NormalizedConversation,
)


class DuplicateConversationError(ValueError):
    """Raised when attempting to insert a duplicate conversation_id."""


class ConversationRepository:
    """Data access layer for agents and normalized conversations."""

    @staticmethod
    def ensure_agents_exist(session: Session, agent_ids: set[str]) -> None:
        """Idempotently register any unknown agent IDs using ON CONFLICT DO NOTHING."""
        if not agent_ids:
            return
        now = datetime.now(timezone.utc)
        rows = [
            {
                "agent_id": aid,
                "name": aid,
                "description": None,
                "configuration": {},
                "created_at": now,
                "updated_at": now,
            }
            for aid in sorted(agent_ids)
        ]
        stmt = pg_insert(AgentModel).values(rows).on_conflict_do_nothing(
            index_elements=["agent_id"]
        )
        session.execute(stmt)

    @staticmethod
    def _to_normalized(model: ConversationModel) -> NormalizedConversation:
        payload = dict(model.normalized_data)
        payload.setdefault("conversation_id", model.conversation_id)
        payload.setdefault("agent_id", model.agent_id)
        payload.setdefault("timestamp", model.timestamp)
        return NormalizedConversation.model_validate(payload)

    @staticmethod
    def _to_summary(model: ConversationModel) -> AcceptedConversationSummary:
        data = model.normalized_data or {}
        messages = data.get("messages", [])
        return AcceptedConversationSummary(
            conversation_id=model.conversation_id,
            evaluation_id=str(data.get("evaluation_id", "")),
            agent_id=model.agent_id,
            status=data.get("status", "ready_for_evaluation"),
            message_count=max(1, len(messages)),
            timestamp=model.timestamp,
        )

    def create(
        self,
        session: Session,
        conversation: NormalizedConversation,
        raw_data: dict[str, Any] | None = None,
    ) -> ConversationModel:
        """Persist a single normalized conversation; raises DuplicateConversationError on conflict."""
        self.ensure_agents_exist(session, {conversation.agent_id})
        model = ConversationModel(
            conversation_id=conversation.conversation_id,
            agent_id=conversation.agent_id,
            timestamp=conversation.timestamp,
            raw_data=raw_data,
            normalized_data=conversation.model_dump(mode="json"),
        )
        try:
            with session.begin_nested():
                session.add(model)
                session.flush()
        except IntegrityError as exc:
            raise DuplicateConversationError(
                f"Duplicate conversation_id '{conversation.conversation_id}' already exists."
            ) from exc
        return model

    def create_batch(
        self,
        session: Session,
        conversations: list[NormalizedConversation],
        raw_map: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[list[ConversationModel], list[tuple[NormalizedConversation, str]]]:
        """Persist a batch of conversations, rejecting any IDs already in PostgreSQL."""
        if not conversations:
            return [], []

        candidate_ids = [c.conversation_id for c in conversations]
        existing_rows = session.execute(
            select(ConversationModel.conversation_id).where(
                ConversationModel.conversation_id.in_(candidate_ids)
            )
        ).scalars().all()
        existing_set = set(existing_rows)

        to_insert: list[NormalizedConversation] = []
        rejected: list[tuple[NormalizedConversation, str]] = []
        for conv in conversations:
            if conv.conversation_id in existing_set:
                rejected.append(
                    (
                        conv,
                        f"Duplicate conversation_id '{conv.conversation_id}' already exists.",
                    )
                )
            else:
                to_insert.append(conv)

        if not to_insert:
            return [], rejected

        self.ensure_agents_exist(session, {c.agent_id for c in to_insert})
        models = [
            ConversationModel(
                conversation_id=conv.conversation_id,
                agent_id=conv.agent_id,
                timestamp=conv.timestamp,
                raw_data=raw_map.get(conv.conversation_id) if raw_map else None,
                normalized_data=conv.model_dump(mode="json"),
            )
            for conv in to_insert
        ]
        session.add_all(models)
        session.flush()
        return models, rejected

    def get_by_id(
        self, session: Session, conversation_id: str
    ) -> NormalizedConversation | None:
        """Retrieve a single normalized conversation by external conversation_id."""
        stmt = select(ConversationModel).where(
            ConversationModel.conversation_id == conversation_id.strip()
        )
        model = session.execute(stmt).scalar_one_or_none()
        if model is None:
            return None
        return self._to_normalized(model)

    def get_many_by_ids(
        self, session: Session, conversation_ids: list[str]
    ) -> dict[str, NormalizedConversation]:
        """Retrieve multiple normalized conversations in one query."""
        cleaned = [cid.strip() for cid in conversation_ids if cid.strip()]
        if not cleaned:
            return {}
        stmt = select(ConversationModel).where(
            ConversationModel.conversation_id.in_(cleaned)
        )
        models = session.execute(stmt).scalars().all()
        return {m.conversation_id: self._to_normalized(m) for m in models}

    def list_paginated(
        self,
        session: Session,
        page: int = 1,
        page_size: int = 50,
        agent_id: str | None = None,
    ) -> tuple[list[AcceptedConversationSummary], int]:
        """Return paginated conversation summaries and total matching count."""
        base_filter = []
        if agent_id:
            base_filter.append(ConversationModel.agent_id == agent_id.strip())

        count_stmt = select(func.count(ConversationModel.id))
        if base_filter:
            count_stmt = count_stmt.where(*base_filter)
        total_count = int(session.execute(count_stmt).scalar_one())

        offset = (page - 1) * page_size
        items_stmt = (
            select(ConversationModel)
            .where(*base_filter)
            .order_by(ConversationModel.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
        models = session.execute(items_stmt).scalars().all()
        return [self._to_summary(m) for m in models], total_count

    def delete_by_id(self, session: Session, conversation_id: str) -> bool:
        """Delete a conversation and cascade-delete its evaluations, findings, and audits."""
        stmt = delete(ConversationModel).where(
            ConversationModel.conversation_id == conversation_id.strip()
        )
        result = session.execute(stmt)
        return (result.rowcount or 0) > 0

    def delete_older_than(self, session: Session, cutoff: datetime) -> int:
        """Delete conversations created before cutoff (retention policy enforcement)."""
        stmt = delete(ConversationModel).where(ConversationModel.created_at < cutoff)
        result = session.execute(stmt)
        return int(result.rowcount or 0)
