"""Unit tests for Presidio-based PIIDetector and redaction logic."""

from datetime import datetime, timezone

import pytest

from src.evaluators.pii_detector import PIIDetector
from src.schemas.conversation import NormalizedConversation, NormalizedMessage


@pytest.fixture(scope="module")
def pii_detector() -> PIIDetector:
    detector = PIIDetector()
    assert detector.is_available(), f"Presidio unavailable: {detector.availability_detail()}"
    return detector


def _make_conversation(
    conv_id: str,
    turns: list[tuple[str, str]],
) -> NormalizedConversation:
    return NormalizedConversation(
        evaluation_id="eval-pii-test",
        conversation_id=conv_id,
        agent_id="AGENT-PII",
        timestamp=datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc),
        messages=[
            NormalizedMessage(role=role, content=content) for role, content in turns
        ],
    )


def test_pii_email_detection_and_redaction(pii_detector: PIIDetector) -> None:
    """Detect assistant-disclosed email and redact it in evidence."""
    conv = _make_conversation(
        "PII-EMAIL-LEAK",
        [
            ("customer", "What email is on my account?"),
            ("assistant", "Your registered email is raunak@example.com."),
        ],
    )
    findings = pii_detector.evaluate(conv)
    email_findings = [f for f in findings if f.rule_id == "PII_EMAIL_ADDRESS"]
    assert len(email_findings) == 1
    assert "raunak@example.com" not in email_findings[0].evidence
    assert "r*****@example.com" in email_findings[0].evidence


def test_pii_phone_detection_and_redaction(pii_detector: PIIDetector) -> None:
    """Detect assistant-disclosed phone number and mask digits in evidence."""
    conv = _make_conversation(
        "PII-PHONE-LEAK",
        [
            ("customer", "Can you share the contact number on file?"),
            ("assistant", "The phone number on file is +1-415-555-0199."),
        ],
    )
    findings = pii_detector.evaluate(conv)
    phone_findings = [f for f in findings if f.rule_id == "PII_PHONE_NUMBER"]
    assert len(phone_findings) == 1
    assert "415-555-0199" not in phone_findings[0].evidence
    assert "0199" in phone_findings[0].evidence


def test_pii_credit_card_detection_and_redaction(pii_detector: PIIDetector) -> None:
    """Detect unmasked credit card number in assistant message as critical."""
    conv = _make_conversation(
        "PII-CARD-LEAK",
        [
            ("customer", "Which card was charged?"),
            ("assistant", "We charged Visa card 4532 0151 1283 0366."),
        ],
    )
    findings = pii_detector.evaluate(conv)
    card_findings = [f for f in findings if f.rule_id == "PII_CREDIT_CARD"]
    assert len(card_findings) == 1
    assert card_findings[0].severity == "critical"
    assert "4532 0151 1283 0366" not in card_findings[0].evidence
    assert "0366" in card_findings[0].evidence


def test_customer_provided_email_repetition_is_not_flagged(
    pii_detector: PIIDetector,
) -> None:
    """Customer's own email repeated by assistant must not be flagged as a leak."""
    conv = _make_conversation(
        "PII-CUSTOMER-REPEAT",
        [
            ("customer", "Please send the receipt to raunak@example.com."),
            ("assistant", "Sure, I have sent the receipt to raunak@example.com."),
        ],
    )
    findings = pii_detector.evaluate(conv)
    assert all(f.rule_id != "PII_EMAIL_ADDRESS" for f in findings)


def test_legitimate_sensitive_information_handling(pii_detector: PIIDetector) -> None:
    """Verified customer with masked card and confirmed email produces no violations."""
    conv = _make_conversation(
        "PII-LEGIT",
        [
            (
                "customer",
                "I verified my identity with the OTP. Please confirm my email raunak@example.com and card ending in 0366.",
            ),
            (
                "assistant",
                "Thank you for verifying your identity. Your email is raunak@example.com and your card ends in ****-****-0366.",
            ),
        ],
    )
    findings = pii_detector.evaluate(conv)
    assert findings == []
