"""Conversation normalization utilities."""

import uuid
from datetime import datetime, timezone
from typing import Any

from src.schemas.conversation import (
    CanonicalRole,
    NormalizedConversation,
    NormalizedMessage,
)

ROLE_ALIASES: dict[str, CanonicalRole] = {
    "customer": "customer",
    "user": "customer",
    "client": "customer",
    "caller": "customer",
    "human": "customer",
    "assistant": "assistant",
    "agent": "assistant",
    "bot": "assistant",
    "ai": "assistant",
    "model": "assistant",
    "system": "system",
}


def normalize_role(raw_role: str) -> CanonicalRole:
    """Map supported role aliases to canonical VoiceGuard roles."""
    cleaned = raw_role.strip().lower()
    if cleaned not in ROLE_ALIASES:
        raise ValueError(f"Unsupported role: '{raw_role}'.")
    return ROLE_ALIASES[cleaned]


def parse_and_normalize_timestamp(raw_ts: Any) -> datetime:
    """Parse an ISO-8601 timestamp or datetime and normalize it to UTC."""
    if isinstance(raw_ts, datetime):
        dt = raw_ts
    elif isinstance(raw_ts, str):
        cleaned = raw_ts.strip()
        if not cleaned:
            raise ValueError("Timestamp cannot be empty.")
        # Reject purely numeric strings that Python <3.11 or custom parsers might accept
        if cleaned.isdigit():
            raise ValueError(f"Invalid ISO-8601 timestamp: '{raw_ts}'.")
        if cleaned.endswith(("Z", "z")):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
    else:
        raise ValueError("Timestamp must be an ISO-8601 string or datetime.")

    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_conversation(
    raw_data: dict[str, Any],
    evaluation_id: str | None = None,
) -> NormalizedConversation:
    """Normalize a validated raw conversation dict without mutating the input."""
    conv_id = str(raw_data["conversation_id"]).strip()
    agent_id = str(raw_data["agent_id"]).strip()
    conv_timestamp = parse_and_normalize_timestamp(raw_data["timestamp"])

    normalized_messages: list[NormalizedMessage] = []
    for msg in raw_data["messages"]:
        msg_ts_raw = msg.get("timestamp")
        msg_ts = (
            parse_and_normalize_timestamp(msg_ts_raw)
            if msg_ts_raw is not None and str(msg_ts_raw).strip() != ""
            else None
        )
        normalized_messages.append(
            NormalizedMessage(
                role=normalize_role(str(msg["role"])),
                content=str(msg["content"]).strip(),
                timestamp=msg_ts,
            )
        )

    return NormalizedConversation(
        evaluation_id=evaluation_id or str(uuid.uuid4()),
        conversation_id=conv_id,
        agent_id=agent_id,
        timestamp=conv_timestamp,
        messages=normalized_messages,
        status="ready_for_evaluation",
    )
