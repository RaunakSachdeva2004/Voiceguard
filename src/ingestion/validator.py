"""Conversation schema and security validation."""

from typing import Any

from src.config import Settings
from src.ingestion.normalizer import (
    ROLE_ALIASES,
    normalize_conversation,
    parse_and_normalize_timestamp,
)
from src.schemas.conversation import IngestionErrorDetail, NormalizedConversation

SUPPORTED_ROLES_DISPLAY = ", ".join(sorted(set(ROLE_ALIASES.values())))


def validate_upload_size(raw_bytes: bytes, settings: Settings) -> str | None:
    """Return an error message if raw_bytes exceeds the configured upload size limit."""
    max_bytes = settings.max_upload_size_mb * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        return (
            f"File size ({len(raw_bytes)} bytes) exceeds maximum allowed upload size "
            f"of {settings.max_upload_size_mb} MB ({max_bytes} bytes)."
        )
    return None


def _validate_single_item(
    item: Any,
    index: int,
    seen_ids: set[str],
    settings: Settings,
) -> list[IngestionErrorDetail]:
    """Validate one raw conversation record and return all field-level errors."""
    errors: list[IngestionErrorDetail] = []

    if not isinstance(item, dict):
        errors.append(
            IngestionErrorDetail(
                index=index,
                conversation_id=None,
                field="record",
                error="Each conversation record must be a JSON object.",
            )
        )
        return errors

    raw_conv_id = item.get("conversation_id")
    conv_id = raw_conv_id.strip() if isinstance(raw_conv_id, str) else ""

    if not isinstance(raw_conv_id, str) or not conv_id:
        errors.append(
            IngestionErrorDetail(
                index=index,
                conversation_id=None,
                field="conversation_id",
                error="Missing or empty 'conversation_id'.",
            )
        )
    else:
        if conv_id in seen_ids:
            errors.append(
                IngestionErrorDetail(
                    index=index,
                    conversation_id=conv_id,
                    field="conversation_id",
                    error=f"Duplicate conversation_id '{conv_id}' within the same batch.",
                )
            )
            return errors
        seen_ids.add(conv_id)

    err_conv_id = conv_id or None

    if item.get("_agent_id_conflict"):
        errors.append(
            IngestionErrorDetail(
                index=index,
                conversation_id=err_conv_id,
                field="agent_id",
                error=(
                    f"Conflicting 'agent_id' values found across CSV rows for "
                    f"conversation_id '{conv_id}'."
                ),
            )
        )

    raw_agent_id = item.get("agent_id")
    if not isinstance(raw_agent_id, str) or not raw_agent_id.strip():
        errors.append(
            IngestionErrorDetail(
                index=index,
                conversation_id=err_conv_id,
                field="agent_id",
                error="Missing or empty 'agent_id'.",
            )
        )

    raw_timestamp = item.get("timestamp")
    if raw_timestamp is None or (
        isinstance(raw_timestamp, str) and not raw_timestamp.strip()
    ):
        errors.append(
            IngestionErrorDetail(
                index=index,
                conversation_id=err_conv_id,
                field="timestamp",
                error="Missing 'timestamp'. Expected an ISO-8601 timestamp.",
            )
        )
    else:
        try:
            parse_and_normalize_timestamp(raw_timestamp)
        except (ValueError, TypeError) as exc:
            errors.append(
                IngestionErrorDetail(
                    index=index,
                    conversation_id=err_conv_id,
                    field="timestamp",
                    error=f"Invalid 'timestamp': {exc}",
                )
            )

    raw_messages = item.get("messages")
    if not isinstance(raw_messages, list):
        errors.append(
            IngestionErrorDetail(
                index=index,
                conversation_id=err_conv_id,
                field="messages",
                error="Missing or invalid 'messages': expected a non-empty list.",
            )
        )
        return errors

    if len(raw_messages) == 0:
        errors.append(
            IngestionErrorDetail(
                index=index,
                conversation_id=err_conv_id,
                field="messages",
                error="Conversation 'messages' array cannot be empty.",
            )
        )
        return errors

    if len(raw_messages) > settings.max_messages_per_conversation:
        errors.append(
            IngestionErrorDetail(
                index=index,
                conversation_id=err_conv_id,
                field="messages",
                error=(
                    f"Message count ({len(raw_messages)}) exceeds maximum allowed "
                    f"of {settings.max_messages_per_conversation}."
                ),
            )
        )
        return errors

    for msg_idx, msg in enumerate(raw_messages):
        if not isinstance(msg, dict):
            errors.append(
                IngestionErrorDetail(
                    index=index,
                    conversation_id=err_conv_id,
                    field=f"messages[{msg_idx}]",
                    error="Each message must be an object with 'role' and 'content'.",
                )
            )
            continue

        raw_role = msg.get("role")
        if not isinstance(raw_role, str) or not raw_role.strip():
            errors.append(
                IngestionErrorDetail(
                    index=index,
                    conversation_id=err_conv_id,
                    field=f"messages[{msg_idx}].role",
                    error="Missing or empty message 'role'.",
                )
            )
        elif raw_role.strip().lower() not in ROLE_ALIASES:
            errors.append(
                IngestionErrorDetail(
                    index=index,
                    conversation_id=err_conv_id,
                    field=f"messages[{msg_idx}].role",
                    error=(
                        f"Unsupported role '{raw_role}'. "
                        f"Supported canonical roles: {SUPPORTED_ROLES_DISPLAY}."
                    ),
                )
            )

        raw_content = msg.get("content")
        if not isinstance(raw_content, str) or not raw_content.strip():
            errors.append(
                IngestionErrorDetail(
                    index=index,
                    conversation_id=err_conv_id,
                    field=f"messages[{msg_idx}].content",
                    error="Missing or empty message 'content'.",
                )
            )
        elif len(raw_content.strip()) > settings.max_message_length:
            errors.append(
                IngestionErrorDetail(
                    index=index,
                    conversation_id=err_conv_id,
                    field=f"messages[{msg_idx}].content",
                    error=(
                        f"Message length ({len(raw_content.strip())} chars) exceeds "
                        f"maximum allowed length of {settings.max_message_length} chars."
                    ),
                )
            )

        msg_ts = msg.get("timestamp")
        if msg_ts is not None and str(msg_ts).strip() != "":
            try:
                parse_and_normalize_timestamp(msg_ts)
            except (ValueError, TypeError) as exc:
                errors.append(
                    IngestionErrorDetail(
                        index=index,
                        conversation_id=err_conv_id,
                        field=f"messages[{msg_idx}].timestamp",
                        error=f"Invalid message 'timestamp': {exc}",
                    )
                )

    return errors


def validate_and_normalize_batch(
    raw_items: list[Any],
    settings: Settings,
) -> tuple[list[NormalizedConversation], list[IngestionErrorDetail]]:
    """Validate a list of raw conversation records and normalize valid ones."""
    accepted: list[NormalizedConversation] = []
    errors: list[IngestionErrorDetail] = []
    seen_ids: set[str] = set()

    for idx, item in enumerate(raw_items):
        item_errors = _validate_single_item(item, idx, seen_ids, settings)
        if item_errors:
            errors.extend(item_errors)
            continue
        accepted.append(normalize_conversation(item))

    return accepted, errors
