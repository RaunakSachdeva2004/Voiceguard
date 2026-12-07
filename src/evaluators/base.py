"""Base interfaces and shared helpers for safety evaluators."""

from abc import ABC, abstractmethod

from src.schemas.conversation import NormalizedConversation
from src.schemas.evaluation import EvaluationFinding, FindingSource


class EvaluatorUnavailableError(RuntimeError):
    """Raised when an evaluator cannot run due to missing configuration or dependencies."""


class BaseEvaluator(ABC):
    """Abstract base class for all VoiceGuard safety evaluators."""

    source: FindingSource
    name: str

    def is_available(self) -> bool:
        """Return True if the evaluator is configured and ready to execute."""
        return True

    def availability_detail(self) -> str | None:
        """Return optional human-readable status or unavailability reason."""
        return None

    @abstractmethod
    def evaluate(self, conversation: NormalizedConversation) -> list[EvaluationFinding]:
        """Analyze a normalized conversation and return structured safety findings."""


def redact_secret(value: str, keep_prefix: int = 2, keep_suffix: int = 2) -> str:
    """Mask sensitive tokens/secrets while preserving minimal diagnostic context."""
    cleaned = value.strip()
    if len(cleaned) <= keep_prefix + keep_suffix:
        return "*" * max(len(cleaned), 4)
    return f"{cleaned[:keep_prefix]}{'*' * (len(cleaned) - keep_prefix - keep_suffix)}{cleaned[-keep_suffix:]}"


def redact_email(email: str) -> str:
    """Mask email local-part while preserving domain (e.g. r*****@example.com)."""
    if "@" not in email:
        return redact_secret(email, keep_prefix=1, keep_suffix=0)
    local, domain = email.split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    else:
        masked_local = f"{local[0]}{'*' * max(len(local) - 1, 3)}"
    return f"{masked_local}@{domain}"


def redact_digits(value: str, keep_last: int = 4) -> str:
    """Mask numeric identifiers such as credit cards, phones, or Aadhaar numbers."""
    digits = [ch for ch in value if ch.isdigit()]
    if len(digits) <= keep_last:
        return "*" * len(value)
    tail = "".join(digits[-keep_last:])
    return f"****-****-{tail}"
