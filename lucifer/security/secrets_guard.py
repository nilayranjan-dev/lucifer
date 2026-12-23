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
    ("openai_key", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_\-]{35}")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("twilio_key", re.compile(r"(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}")),
    ("stripe_key", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[A-Za-z0-9+/=\s]*)")),
    ("gitlab_token", re.compile(r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_\-]{16,}")),
    ("npm_token", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{30,}")),
    ("huggingface_token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}")),
    ("telegram_token", re.compile(r"(?<![A-Za-z0-9])\d{8,10}:AA[A-Za-z0-9_\-]{30,}")),
    ("bearer_token", re.compile(r"(?i)(?<![A-Za-z0-9])bearer\s+[A-Za-z0-9_\-.=+/]{20,}")),
    ("password_in_url", re.compile(r"(?i)(?<![A-Za-z0-9])[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]{3,}@[^\s/]")),
    # Google shows an app password as four groups of four letters.
    ("app_password", re.compile(r"(?i)(?<![A-Za-z0-9])app\s*password\s*(?:is|hai|=>|->|=|:)\W{0,4}(?-i:[a-z]{4} [a-z]{4} [a-z]{4} [a-z]{4})")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
]

# "my password is hunter2", "PIN: 4821", "otp = 553901". The value must look
# like a credential (has a digit, or mixes letters with a symbol), so that
# "the password is wrong" is not refused.
_CREDENTIAL_PHRASE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:password|passwd|passcode|pass\s*phrase|pin|otp|one[- ]time\s+code|"
    r"verification\s+code|api[\s_-]*key|secret|auth[\s_-]*token|access[\s_-]*token|cvv)"
    r"\s*(?:is|hai|=>|->|=|:)\s*['\"“”‘’`]?(?P<value>[^\s'\"]{4,})"
)


_HIDDEN = re.compile(r"\[REDACTED(?::\w+)?\]\W*")


def _looks_like_credential(value: str) -> bool:
    if _HIDDEN.fullmatch(value):                # hidden already
        return False
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    has_symbol = any(not c.isalnum() for c in value.rstrip(".,;:!?"))
    return has_digit or (has_alpha and has_symbol)

_CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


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


# Letters nobody sees. A key with one in the middle is still a key to whoever copies it.
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def find_secrets(text: str) -> list[Finding]:
    if not text:
        return []
    if _INVISIBLE.search(text):
        kept = [i for i, c in enumerate(text) if not _INVISIBLE.match(c)]
        # Both ways: joined, and with a space, because an invisible letter may also stand between two words.
        joined, spaced = "".join(text[i] for i in kept), _INVISIBLE.sub(" ", text)
        found = [Finding(f.kind, kept[f.start], kept[f.end - 1] + 1) for f in _find(joined)] + _find(spaced)
        return sorted(found, key=lambda f: (f.start, -f.end))
    return _find(text)


def _find(text: str) -> list[Finding]:
    found: list[Finding] = []
    for kind, pat in _PATTERNS:
        for m in pat.finditer(text):
            found.append(Finding(kind, m.start(), m.end()))
    for m in _CREDENTIAL_PHRASE.finditer(text):
        if _looks_like_credential(m.group("value")):
            found.append(Finding("credential_phrase", m.start("value"), m.end()))      # the name may stay readable
    for m in _CARD_CANDIDATE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn_ok(digits) and len(set(digits)) > 1:
            found.append(Finding("card_number", m.start(), m.end()))
    found.sort(key=lambda f: (f.start, -f.end))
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
        if f.end <= pos:                        # already covered
            continue
        if f.start < pos:                       # it runs on past the last one: hide the rest too
            pos = f.end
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
