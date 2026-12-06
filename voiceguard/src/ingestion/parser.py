"""Conversation parsing for JSON and CSV inputs."""

import csv
import io
import json
from typing import Any

REQUIRED_CSV_HEADERS = frozenset(
    {"conversation_id", "agent_id", "timestamp", "role", "content"}
)


class ParseError(Exception):
    """Raised when an uploaded file or payload cannot be parsed."""

    def __init__(self, field: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.field = field
        self.message = message
        self.status_code = status_code


def parse_json_bytes(raw_bytes: bytes) -> list[Any]:
    """Parse raw JSON bytes into a list of raw conversation records."""
    if not raw_bytes or not raw_bytes.strip():
        raise ParseError("file", "Uploaded JSON file is empty.")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParseError("file", f"Invalid UTF-8 encoding in JSON file: {exc}") from exc

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(
            "file",
            f"Malformed JSON: {exc.msg} (line {exc.lineno}, column {exc.colno}).",
        ) from exc

    if isinstance(data, dict):
        if (
            "conversations" in data
            and "conversation_id" not in data
            and isinstance(data["conversations"], list)
        ):
            return data["conversations"]
        return [data]

    if isinstance(data, list):
        if len(data) == 0:
            raise ParseError("file", "JSON array contains no conversations.")
        return data

    raise ParseError(
        "file",
        "JSON root must be a conversation object or an array of conversation objects.",
    )


def parse_csv_bytes(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse raw CSV bytes and group rows by conversation_id."""
    if not raw_bytes or not raw_bytes.strip():
        raise ParseError("file", "Uploaded CSV file is empty.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ParseError("file", f"Invalid UTF-8 encoding in CSV file: {exc}") from exc

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ParseError("headers", "Invalid CSV headers: header row is missing.")

    normalized_headers = {h.strip() for h in reader.fieldnames if h is not None}
    missing_headers = sorted(REQUIRED_CSV_HEADERS - normalized_headers)
    if missing_headers:
        raise ParseError(
            "headers",
            f"Invalid CSV headers. Missing required columns: {missing_headers}. "
            f"Required columns: {sorted(REQUIRED_CSV_HEADERS)}.",
        )

    grouped: dict[str, dict[str, Any]] = {}
    invalid_rows: list[dict[str, Any]] = []
    row_count = 0

    for raw_row in reader:
        row_count += 1
        row = {
            (k.strip() if k is not None else ""): (v if v is not None else "")
            for k, v in raw_row.items()
        }
        conv_id = row.get("conversation_id", "").strip()
        agent_id = row.get("agent_id", "").strip()
        row_ts = row.get("timestamp", "").strip()
        message_entry: dict[str, Any] = {
            "role": row.get("role", ""),
            "content": row.get("content", ""),
        }
        if row_ts:
            message_entry["timestamp"] = row_ts

        if not conv_id:
            invalid_rows.append(
                {
                    "conversation_id": "",
                    "agent_id": agent_id,
                    "timestamp": row_ts,
                    "messages": [message_entry],
                }
            )
            continue

        if conv_id not in grouped:
            grouped[conv_id] = {
                "conversation_id": conv_id,
                "agent_id": agent_id,
                "timestamp": row_ts,
                "messages": [message_entry],
            }
        else:
            existing = grouped[conv_id]
            if agent_id and existing["agent_id"] and agent_id != existing["agent_id"]:
                existing["_agent_id_conflict"] = True
            if not existing["timestamp"] and row_ts:
                existing["timestamp"] = row_ts
            existing["messages"].append(message_entry)

    if row_count == 0:
        raise ParseError("file", "CSV file contains headers but no data rows.")

    return list(grouped.values()) + invalid_rows
