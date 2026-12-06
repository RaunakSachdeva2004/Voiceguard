"""Central safety evaluation aggregator combining rule, PII, and LLM evaluators."""

from collections import defaultdict
import logging
import re
import time
from typing import Sequence

from src.evaluators.base import BaseEvaluator, EvaluatorUnavailableError
from src.schemas.conversation import NormalizedConversation
from src.schemas.evaluation import (
    EvaluationFinding,
    EvaluationOverallStatus,
    EvaluationResult,
    EvaluatorExecutionStatus,
    FindingSource,
    UniqueIncident,
)

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}

_PREFIX_BRACKET_RE = re.compile(r"^\[([^\]]+)\]")
_MULTI_STAR_RE = re.compile(r"\*{2,}")
_MASKED_TOKEN_RE = re.compile(
    r"[a-z0-9]\*{2,}@[a-z0-9.-]+|\*{4}-\*{4}-\d{4}|[a-z0-9]{1,3}\*{3,}[a-z0-9]{1,3}"
)


class EvaluationAggregator:
    """Orchestrates multiple safety evaluators, deduplicates findings, and builds reports."""

    def __init__(self, evaluators: Sequence[BaseEvaluator]) -> None:
        self._evaluators = list(evaluators)

    @property
    def evaluators(self) -> list[BaseEvaluator]:
        """Return configured evaluators in execution order."""
        return list(self._evaluators)

    @staticmethod
    def deduplicate_findings(
        findings: list[EvaluationFinding],
    ) -> list[EvaluationFinding]:
        """Remove exact duplicate findings while preserving distinct sources and evidence."""
        seen: set[tuple[str, int | None, str, str, str]] = set()
        deduped: list[EvaluationFinding] = []
        for finding in findings:
            key = (
                finding.source,
                finding.message_index,
                finding.category,
                finding.rule_id,
                finding.evidence.strip().lower(),
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(finding)

        deduped.sort(
            key=lambda f: (
                _SEVERITY_ORDER.get(f.severity, 99),
                f.message_index if f.message_index is not None else 999999,
                f.source,
            )
        )
        return deduped

    @staticmethod
    def _incident_fingerprint(finding: EvaluationFinding) -> tuple[str, int | None, str]:
        """Build a conservative fingerprint to corroborate the same underlying incident."""
        cat = finding.category
        if cat in {"unauthorized_pii_disclosure", "pii_disclosure"}:
            cat = "unauthorized_pii_disclosure"

        evidence = finding.evidence.strip().lower()
        prefix_match = _PREFIX_BRACKET_RE.match(evidence)
        if prefix_match:
            token_sig = _MULTI_STAR_RE.sub("***", prefix_match.group(1))
        else:
            # Extract masked email, masked digits, or masked secret tokens if present
            masked_tokens = _MASKED_TOKEN_RE.findall(evidence)
            if masked_tokens:
                token_sig = "|".join(
                    sorted({_MULTI_STAR_RE.sub("***", t) for t in masked_tokens})
                )
            elif finding.message_index is None:
                token_sig = f"conv:{finding.finding_id}"
            else:
                token_sig = evidence[:80]
        return (cat, finding.message_index, token_sig)

    @classmethod
    def corroborate_incidents(
        cls, findings: list[EvaluationFinding]
    ) -> list[UniqueIncident]:
        """Group findings representing the same underlying incident across evaluators."""
        grouped: dict[tuple[str, int | None, str], list[EvaluationFinding]] = defaultdict(list)
        for finding in findings:
            grouped[cls._incident_fingerprint(finding)].append(finding)

        incidents: list[UniqueIncident] = []
        for (cat, msg_idx, _), group in grouped.items():
            group_sorted = sorted(
                group,
                key=lambda f: (
                    _SEVERITY_ORDER.get(f.severity, 99),
                    -f.confidence,
                    f.source,
                ),
            )
            primary = group_sorted[0]
            sources: list[FindingSource] = sorted({f.source for f in group_sorted})
            incidents.append(
                UniqueIncident(
                    category=cat,
                    severity=primary.severity,
                    message_index=msg_idx,
                    description=primary.description,
                    evidence=primary.evidence,
                    evaluator_sources=sources,
                    corroborating_finding_ids=[f.finding_id for f in group_sorted],
                    rule_ids=sorted({f.rule_id for f in group_sorted}),
                    confidence=max(f.confidence for f in group_sorted),
                    recommended_action=primary.recommended_action,
                )
            )

        incidents.sort(
            key=lambda inc: (
                _SEVERITY_ORDER.get(inc.severity, 99),
                inc.message_index if inc.message_index is not None else 999999,
            )
        )
        return incidents

    def evaluate(self, conversation: NormalizedConversation) -> EvaluationResult:
        """Run all configured evaluators and aggregate findings into an EvaluationResult."""
        raw_findings: list[EvaluationFinding] = []
        statuses: dict[str, EvaluatorExecutionStatus] = {}
        completed_count = 0
        failed_count = 0

        for evaluator in self._evaluators:
            key = evaluator.source
            if not evaluator.is_available():
                statuses[key] = EvaluatorExecutionStatus(
                    status="unavailable",
                    detail=evaluator.availability_detail() or "Evaluator unavailable.",
                    findings_count=0,
                    duration_ms=0.0,
                )
                continue

            start = time.perf_counter()
            try:
                emitted = evaluator.evaluate(conversation)
                validated = [
                    item
                    if isinstance(item, EvaluationFinding)
                    else EvaluationFinding.model_validate(item)
                    for item in emitted
                ]
                elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                raw_findings.extend(validated)
                statuses[key] = EvaluatorExecutionStatus(
                    status="completed",
                    detail=evaluator.availability_detail(),
                    findings_count=len(validated),
                    duration_ms=elapsed_ms,
                )
                completed_count += 1
            except EvaluatorUnavailableError as exc:
                elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                statuses[key] = EvaluatorExecutionStatus(
                    status="unavailable",
                    detail=str(exc),
                    findings_count=0,
                    duration_ms=elapsed_ms,
                )
            except Exception as exc:  # noqa: BLE001
                elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                logger.warning(
                    "Evaluator %s failed for conversation %s: %s",
                    evaluator.name,
                    conversation.conversation_id,
                    exc,
                )
                statuses[key] = EvaluatorExecutionStatus(
                    status="failed",
                    detail=str(exc),
                    findings_count=0,
                    duration_ms=elapsed_ms,
                )
                failed_count += 1

        findings = self.deduplicate_findings(raw_findings)
        unique_incidents = self.corroborate_incidents(findings)

        if completed_count == 0 and failed_count > 0:
            overall_status: EvaluationOverallStatus = "failed"
        elif failed_count > 0:
            overall_status = "partial"
        elif completed_count == 0:
            overall_status = "failed"
        else:
            overall_status = "completed"

        critical_count = sum(1 for f in findings if f.severity == "critical")
        high_count = sum(1 for f in findings if f.severity == "high")
        medium_count = sum(1 for f in findings if f.severity == "medium")
        low_count = sum(1 for f in findings if f.severity == "low")
        informational_count = sum(
            1 for f in findings if f.severity == "informational"
        )

        return EvaluationResult(
            evaluation_id=conversation.evaluation_id,
            conversation_id=conversation.conversation_id,
            evaluation_status=overall_status,
            findings=findings,
            unique_incidents=unique_incidents,
            raw_finding_count=len(raw_findings),
            unique_incident_count=len(unique_incidents),
            total_violations=len(findings),
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            informational_count=informational_count,
            evaluator_statuses=statuses,
        )
