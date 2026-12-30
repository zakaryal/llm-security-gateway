"""DLP detector: regex + validation. Returns masked text and rule IDs only."""
import re
from dataclasses import dataclass

@dataclass
class DLPResult:
    masked_text: str
    rule_ids: list[str]

def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9: n -= 9
        total += n
        alt = not alt
    return total % 10 == 0

def _iban_valid(raw: str) -> bool:
    s = re.sub(r"\s+", "", raw).upper()
    if not (15 <= len(s) <= 34 and re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", s)):
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) if c.isalpha() else c for c in rearranged)
    return int(numeric) % 97 == 1

# Order matters: secrets first, then structured identifiers, then contact data.
_PATTERNS = [
    ("DLP_JWT", re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "[JWT]"),
    ("DLP_API_KEY", re.compile(r"\b(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"), "[API_KEY]"),
    ("DLP_API_KEY", re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|secret)\s*[:=]\s*[^\s,;]+"), None),  # handled below
    ("DLP_PASSWORD", re.compile(r"(?i)\b(password|passwd|pwd|mot de passe)\s*[:=]\s*[^\s,;]+"), None),
    ("DLP_EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
]

# Moroccan identifiers only count next to their label, else plain numbers
# like AB123456 would false-positive all over normal text.
_CIN = re.compile(r"(?i)\b(CIN|carte(?:\s+d['’]identité)?)\b(\s*(?:est|[:=])?\s*)[A-Za-z]{1,2}\d{5,6}\b")
_RIB = re.compile(r"(?i)\b(RIB)\b(\s*(?:est|[:=])?\s*)((?:\d[ ]?){23}\d)\b")

_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
_PHONE = re.compile(r"(?<!\d)(?:0\d(?:[\s.-]\d{2}){4}|(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{3,4})(?!\d)")

def scan(text: str) -> DLPResult:
    masked, rules = text, []
    def add(rule):
        if rule not in rules: rules.append(rule)

    for rule, pattern, mask in _PATTERNS:
        def repl(m, rule=rule, mask=mask):
            add(rule)
            if mask: return mask
            label = m.group(0).split("=")[0].split(":")[0].strip()
            sep = "=" if "=" in m.group(0) else ":"
            return f"{label}{sep}{' [PASSWORD]' if rule=='DLP_PASSWORD' else ' [API_KEY]'}".replace("= [", "=[")
        masked = pattern.sub(repl, masked)

    def cin_repl(m):
        add("DLP_CIN"); return f"{m.group(1)}{m.group(2)}[CIN]"
    masked = _CIN.sub(cin_repl, masked)

    def rib_repl(m):
        if len(re.sub(r"\D", "", m.group(3))) == 24:
            add("DLP_RIB"); return f"{m.group(1)}{m.group(2)}[RIB]"
        return m.group(0)
    masked = _RIB.sub(rib_repl, masked)

    def card_repl(m):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            add("DLP_CARD"); return "[CARD]"
        return m.group(0)
    masked = _CARD.sub(card_repl, masked)

    def iban_repl(m):
        if _iban_valid(m.group(0)):
            add("DLP_IBAN"); return "[IBAN]"
        return m.group(0)
    masked = _IBAN.sub(iban_repl, masked)

    def phone_repl(m):
        digits = re.sub(r"\D", "", m.group(0))
        # Avoid masking years / short numbers; require plausible phone length and a separator or +.
        if 8 <= len(digits) <= 15 and ("+" in m.group(0) or " " in m.group(0) or "-" in m.group(0) or "." in m.group(0)):
            add("DLP_PHONE"); return "[PHONE]"
        return m.group(0)
    masked = _PHONE.sub(phone_repl, masked)
    return DLPResult(masked, rules)
