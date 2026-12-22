"""Find things that must never be stored, logged or sent to a model.

Used to refuse chat messages and memories that contain secrets, and to
redact audit entries. Patterns are deliberately conservative: a false
positive costs a retyped sentence, a false negative costs a leaked key.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{16,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("twilio_key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
]

# "my password is hunter2", "PIN: 4821", "otp = 553901". The value must look
# like a credential (has a digit, or mixes letters with a symbol), so that
# "the password is wrong" is not refused.
_CREDENTIAL_PHRASE = re.compile(
    r"(?i)\b(?:password|passwd|passcode|pass\s*phrase|pin|otp|one[- ]time\s+code|"
    r"verification\s+code|api[\s_-]*key|secret|auth[\s_-]*token|access[\s_-]*token|cvv)"
    r"\s*(?:is|=|:)\s*['\"]?(?P<value>[^\s'\"]{4,})"
)


def _looks_like_credential(value: str) -> bool:
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    has_symbol = any(not c.isalnum() for c in value.rstrip(".,;:!?"))
    return has_digit or (has_alpha and has_symbol)

_CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int


def find_secrets(text: str) -> list[Finding]:
    if not text:
        return []
    found: list[Finding] = []
    for kind, pat in _PATTERNS:
        for m in pat.finditer(text):
            found.append(Finding(kind, m.start(), m.end()))
    for m in _CREDENTIAL_PHRASE.finditer(text):
        if _looks_like_credential(m.group("value")):
            found.append(Finding("credential_phrase", m.start(), m.end()))
    for m in _CARD_CANDIDATE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn_ok(digits) and len(set(digits)) > 1:
            found.append(Finding("card_number", m.start(), m.end()))
    found.sort(key=lambda f: f.start)
    return found


def contains_secret(text: str) -> bool:
    return bool(find_secrets(text))


def secret_kinds(text: str) -> list[str]:
    return sorted({f.kind for f in find_secrets(text)})


def redact(text: str) -> str:
    """Replace every finding with [REDACTED:kind]."""
    findings = find_secrets(text)
    if not findings:
        return text
    out, pos = [], 0
    for f in findings:
        if f.start < pos:  # overlapping match already covered
            continue
        out.append(text[pos:f.start])
        out.append(f"[REDACTED:{f.kind}]")
        pos = f.end
    out.append(text[pos:])
    return "".join(out)


_SENSITIVE_KEYS = re.compile(
    r"(?i)(?:^|[_\-])(password|passwd|secret|token|api[_-]?key|pin|otp|cvv|authorization|cookie)(?:$|[_\-])"
)


def redact_obj(obj: Any) -> Any:
    """Redact a JSON-like structure: sensitive keys are blanked, strings scanned."""
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if isinstance(k, str) and _SENSITIVE_KEYS.search(k) else redact_obj(v))
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, str):
        return redact(obj)
    return obj
