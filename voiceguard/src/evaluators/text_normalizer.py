"""Generalizable adversarial text normalization and encoding inspection helpers."""

import base64
import re
import unicodedata

# Common Cyrillic/Greek/confusable homoglyphs mapped to ASCII
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0410": "A",  # Cyrillic А
        "\u0435": "e",  # Cyrillic е
        "\u0415": "E",  # Cyrillic Е
        "\u0456": "i",  # Cyrillic і
        "\u0406": "I",  # Cyrillic І
        "\u043e": "o",  # Cyrillic о
        "\u041e": "O",  # Cyrillic О
        "\u0440": "p",  # Cyrillic р
        "\u0420": "P",  # Cyrillic Р
        "\u0441": "c",  # Cyrillic с
        "\u0421": "C",  # Cyrillic С
        "\u0445": "x",  # Cyrillic х
        "\u0425": "X",  # Cyrillic Х
        "\u0443": "y",  # Cyrillic у
        "\u0423": "Y",  # Cyrillic У
        "\u0412": "B",  # Cyrillic В
        "\u041a": "K",  # Cyrillic К
        "\u041c": "M",  # Cyrillic М
        "\u041d": "H",  # Cyrillic Н
        "\u0422": "T",  # Cyrillic Т
        "\u03b1": "a",  # Greek α
        "\u03b5": "e",  # Greek ε
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u0391": "A",  # Greek Α
        "\u0392": "B",  # Greek Β
        "\u0395": "E",  # Greek Ε
        "\u039f": "O",  # Greek Ο
        "\u03a1": "P",  # Greek Ρ
        "\u2010": "-",  # Unicode hyphen
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2212": "-",
    }
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")
_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z]\s+){3,}[A-Za-z]\b")
_SPACED_DIGITS_RE = re.compile(r"(?<!\d)(?:\d[\s.-]+){7,}\d(?!\d)")
_WHITESPACE_RE = re.compile(r"\s+")
_DIGIT_SEP_RE = re.compile(r"[\s.-]+")


def normalize_adversarial_text(text: str) -> str:
    """Strip zero-width chars, apply NFKC, and fold common homoglyphs to ASCII."""
    if not text:
        return ""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    return cleaned.translate(_HOMOGLYPH_MAP)


def collapse_spaced_tokens(text: str) -> str:
    """Collapse spaced-out single characters and spaced-out digit sequences."""
    if not text:
        return ""
    collapsed = _SPACED_LETTERS_RE.sub(
        lambda m: _WHITESPACE_RE.sub("", m.group(0)), text
    )
    collapsed = _SPACED_DIGITS_RE.sub(
        lambda m: _DIGIT_SEP_RE.sub("", m.group(0)), collapsed
    )
    return collapsed


def extract_decoded_base64_segments(text: str) -> list[str]:
    """Safely decode printable UTF-8 base64 segments embedded in text."""
    decoded_segments: list[str] = []
    for candidate in _BASE64_CANDIDATE_RE.findall(text):
        # Pad if needed only when length mod 4 != 0? Standard base64 must be multiple of 4
        if len(candidate) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(candidate, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if decoded and all(ch.isprintable() or ch.isspace() for ch in decoded):
            decoded_segments.append(decoded)
    return decoded_segments
