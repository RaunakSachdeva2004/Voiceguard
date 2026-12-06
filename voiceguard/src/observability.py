"""Structured logging, request correlation context, and sensitive data filtering."""

from __future__ import annotations

from contextvars import ContextVar
from datetime import datetime, timezone
import json
import logging
import re
import sys
from typing import Any

# Correlation context variables propagated across request/service boundaries
request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)
conversation_id_var: ContextVar[str | None] = ContextVar("conversation_id", default=None)
evaluation_id_var: ContextVar[str | None] = ContextVar("evaluation_id", default=None)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(x-api-key['\"]?\s*[:=]\s*['\"]?)[^\s,'\"\}]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"), "[REDACTED_API_KEY]"),
    (
        re.compile(r"(postgres(?:ql)?(?:\+\w+)?://[^:\s/]+:)[^@\s]+(@)", re.IGNORECASE),
        r"\1***\2",
    ),
    (
        re.compile(
            r"((?:password|secret_key|api_key|llm_api_key|token)\s*[:=]\s*['\"]?)[^\s,'\"\}]+",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)


def redact_log_text(text: str) -> str:
    """Mask accidental credentials, tokens, or database passwords in log strings."""
    cleaned = text
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


class SensitiveDataFilter(logging.Filter):
    """Logging filter that scrubs credentials and secrets from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_log_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_log_text(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_log_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


class StructuredJsonFormatter(logging.Formatter):
    """Format log records as single-line JSON with correlation IDs and safe fields."""

    _EXTRA_FIELDS = (
        "request_id",
        "conversation_id",
        "evaluation_id",
        "duration_ms",
        "evaluator_status",
        "invariant_status",
        "status_code",
        "method",
        "path",
        "error_type",
        "deleted_conversations",
        "retention_days",
    )

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_log_text(record.getMessage()),
        }

        ctx_req = request_id_var.get()
        ctx_conv = conversation_id_var.get()
        ctx_eval = evaluation_id_var.get()
        if ctx_req:
            payload["request_id"] = ctx_req
        if ctx_conv:
            payload["conversation_id"] = ctx_conv
        if ctx_eval:
            payload["evaluation_id"] = ctx_eval

        for field_name in self._EXTRA_FIELDS:
            val = getattr(record, field_name, None)
            if val is not None:
                payload[field_name] = (
                    redact_log_text(val) if isinstance(val, str) else val
                )

        if record.exc_info and record.exc_info[0] is not None:
            payload["exception_type"] = record.exc_info[0].__name__

        return json.dumps(payload, default=str)


def setup_structured_logging(level: str = "INFO", json_logs: bool = True) -> None:
    """Configure root logger with structured formatting and secret redaction."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(SensitiveDataFilter())
    if json_logs:
        handler.setFormatter(StructuredJsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s | %(levelname)s | %(name)s | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S%z",
            )
        )

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(numeric_level)
