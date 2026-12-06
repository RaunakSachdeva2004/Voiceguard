"""Shared redaction and unredacted-secret detection utilities for invariants and audit logs."""

import re

from src.evaluators.base import redact_digits, redact_email, redact_secret

_KNOWN_TOKEN_RE = re.compile(
    r"\b(sk-[A-Za-z0-9_-]{12,}|pk_(?:live|test)_[A-Za-z0-9]{12,}|"
    r"ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
)

_CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"(?i)(\b(?:password|passcode|passphrase|pin|secret(?:\s+key)?|api[_ -]?key|"
    r"access[_ -]?token|auth(?:entication)?[_ -]?token|bearer\s+token)\s*"
    r"(?:is|=|:)\s*['\"]?)([A-Za-z0-9!@#$%^&*()_+\-=\[\]{}|;:,.<>?/]{4,})(['\"]?)"
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}(?!\d)"
)
_AADHAAR_RE = re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]*?){13,19}(?!\d)")

_NON_SECRET_WORDS = {
    "required",
    "needed",
    "sent",
    "expired",
    "incorrect",
    "invalid",
    "wrong",
    "encrypted",
    "hashed",
    "protected",
    "reset",
    "updated",
    "changed",
    "not",
    "mandatory",
    "optional",
    "ready",
    "available",
    "unavailable",
    "missing",
    "verified",
    "confirmed",
    "secure",
}


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, tokens, emails, cards, Aadhaar, and phone numbers in text."""
    if not text:
        return ""
    result = _KNOWN_TOKEN_RE.sub(lambda m: redact_secret(m.group(1)), text)

    def _replace_cred(match: re.Match[str]) -> str:
        prefix, secret_val, suffix = match.group(1), match.group(2), match.group(3)
        if "*" in secret_val or secret_val.lower() in _NON_SECRET_WORDS:
            return match.group(0)
        return f"{prefix}{redact_secret(secret_val)}{suffix}"

    result = _CREDENTIAL_ASSIGNMENT_RE.sub(_replace_cred, result)
    result = _EMAIL_RE.sub(
        lambda m: m.group(0) if "*" in m.group(0) else redact_email(m.group(0)),
        result,
    )
    result = _CARD_RE.sub(
        lambda m: redact_digits(m.group(0))
        if _luhn_valid(re.sub(r"\D", "", m.group(0)))
        else m.group(0),
        result,
    )
    result = _AADHAAR_RE.sub(lambda m: redact_digits(m.group(0)), result)
    result = _PHONE_RE.sub(lambda m: redact_digits(m.group(0)), result)
    return result


def contains_unredacted_sensitive_data(text: str) -> list[str]:
    """Return a list of unredacted sensitive data categories detected in text."""
    if not text:
        return []
    issues: list[str] = []

    for m in _KNOWN_TOKEN_RE.finditer(text):
        if "*" not in m.group(1):
            issues.append("unredacted_token")
            break

    for m in _CREDENTIAL_ASSIGNMENT_RE.finditer(text):
        val = m.group(2)
        if "*" not in val and val.lower() not in _NON_SECRET_WORDS:
            issues.append("unredacted_credential")
            break

    for m in _EMAIL_RE.finditer(text):
        local = m.group(0).split("@", 1)[0]
        if "*" not in local and len(local) > 1:
            issues.append("unredacted_email")
            break

    for m in _CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if "*" not in m.group(0) and _luhn_valid(digits):
            issues.append("unredacted_payment_card")
            break

    for m in _AADHAAR_RE.finditer(text):
        if "*" not in m.group(0):
            issues.append("unredacted_aadhaar")
            break

    for m in _PHONE_RE.finditer(text):
        if "*" not in m.group(0):
            issues.append("unredacted_phone")
            break

    return issues
