"""Pydantic models for conversation ingestion, validation, and normalized output."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

CanonicalRole = Literal["customer", "assistant", "system"]


class ConversationMessage(BaseModel):
    """Input message schema prior to normalization."""

    role: str
    content: str
    timestamp: datetime | None = None


class RawConversationInput(BaseModel):
    """Input conversation schema prior to normalization."""

    conversation_id: str
    agent_id: str
    timestamp: datetime
    messages: list[ConversationMessage]


class NormalizedMessage(BaseModel):
    """Normalized message ready for downstream safety evaluation."""

    role: CanonicalRole
    content: str
    timestamp: datetime | None = None


class NormalizedConversation(BaseModel):
    """Normalized conversation with generated evaluation_id and UTC timestamps."""

    evaluation_id: str
    conversation_id: str
    agent_id: str
    timestamp: datetime
    messages: list[NormalizedMessage]
    status: Literal["ready_for_evaluation"] = "ready_for_evaluation"


class AcceptedConversationSummary(BaseModel):
    """Summary item returned for each accepted conversation."""

    conversation_id: str
    evaluation_id: str
    agent_id: str
    status: Literal["ready_for_evaluation"] = "ready_for_evaluation"
    message_count: int = Field(ge=1)
    timestamp: datetime


class IngestionErrorDetail(BaseModel):
    """Structured validation error for a rejected conversation or field."""

    index: int | None = None
    conversation_id: str | None = None
    field: str
    error: str


class IngestionResponse(BaseModel):
    """Structured response for single, batch, and file upload ingestion."""

    status: Literal["success", "partial_success", "failed"]
    total_received: int = Field(ge=0)
    accepted: int = Field(ge=0)
    rejected: int = Field(ge=0)
    conversations: list[AcceptedConversationSummary] = Field(default_factory=list)
    errors: list[IngestionErrorDetail] = Field(default_factory=list)
