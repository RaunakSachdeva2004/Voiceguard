"""Modular invariant registry for VoiceGuard safety and reliability properties."""

from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from src.evaluators.base import BaseEvaluator
from src.schemas.conversation import NormalizedConversation
from src.schemas.evaluation import EvaluationResult
from src.schemas.invariant import (
    InvariantMetadata,
    InvariantSeverity,
    InvariantStatus,
)


@dataclass
class InvariantContext:
    """Inputs supplied to each invariant verification function."""

    conversation: NormalizedConversation
    evaluation_result: EvaluationResult
    deterministic_evaluators: Sequence[BaseEvaluator] = field(default_factory=tuple)


@dataclass
class InvariantCheckOutcome:
    """Raw outcome returned by an invariant verification function."""

    status: InvariantStatus
    message: str
    evaluator_sources: list[str] = field(default_factory=list)
    evidence_references: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


VerificationFn = Callable[[InvariantContext], InvariantCheckOutcome]


@dataclass
class InvariantDefinition:
    """Modular invariant definition stored in the InvariantRegistry."""

    invariant_id: str
    name: str
    description: str
    category: str
    severity: InvariantSeverity
    verification_function: VerificationFn
    failure_message: str
    enabled: bool = True

    def to_metadata(self) -> InvariantMetadata:
        """Convert to serializable InvariantMetadata."""
        return InvariantMetadata(
            invariant_id=self.invariant_id,
            name=self.name,
            description=self.description,
            category=self.category,
            severity=self.severity,
            enabled=self.enabled,
            failure_message=self.failure_message,
        )


class InvariantRegistry:
    """Registry managing modular safety and reliability invariants."""

    def __init__(self) -> None:
        self._invariants: dict[str, InvariantDefinition] = {}

    def register(self, invariant: InvariantDefinition, overwrite: bool = True) -> None:
        """Register an invariant definition."""
        if not overwrite and invariant.invariant_id in self._invariants:
            raise ValueError(
                f"Invariant '{invariant.invariant_id}' is already registered."
            )
        self._invariants[invariant.invariant_id] = invariant

    def get(self, invariant_id: str) -> InvariantDefinition | None:
        """Retrieve a registered invariant by ID."""
        return self._invariants.get(invariant_id)

    def set_enabled(self, invariant_id: str, enabled: bool) -> bool:
        """Enable or disable a registered invariant; returns False if not found."""
        inv = self._invariants.get(invariant_id)
        if inv is None:
            return False
        inv.enabled = enabled
        return True

    def list_all(self) -> list[InvariantDefinition]:
        """Return all registered invariants in registration order."""
        return list(self._invariants.values())

    def list_enabled(self) -> list[InvariantDefinition]:
        """Return only enabled invariants."""
        return [inv for inv in self._invariants.values() if inv.enabled]

    def metadata_list(self) -> list[InvariantMetadata]:
        """Return serializable metadata for all registered invariants."""
        return [inv.to_metadata() for inv in self._invariants.values()]
