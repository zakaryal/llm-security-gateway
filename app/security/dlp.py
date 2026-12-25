"""Data-loss prevention (Phase 3): detect and redact sensitive data
in incoming requests AND outgoing provider responses.

Primary engine: Microsoft Presidio (presidio-analyzer +
presidio-anonymizer, declared in requirements.txt) with custom
recognizers for API keys / IBAN / payment cards on top of its
built-in EMAIL_ADDRESS and PHONE_NUMBER recognizers. Person names
are NOT redacted by default: NER cannot tell "Albert Einstein"
(public knowledge, ordinary question) from a private individual,
and redacting every name breaks normal use. Set
DLP_REDACT_PERSON_NAMES=true to opt in.

Fallback: if Presidio or its spaCy model is unavailable in the
environment, a documented regex recognizer set (checksum-validated
for cards and IBANs, heuristic for person names) keeps the gateway
protected and testable. The active engine is reported honestly via
DLPEngine.engine_name and /health — the README states what actually
ran in verification. Redaction is irreversible: placeholders like
<EMAIL_ADDRESS> replace the value; originals are never stored.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass

logger = logging.getLogger("gateway.dlp")


@dataclass
class Finding:
    entity_type: str
    start: int
    end: int
    score: float = 1.0
    source: str = "fallback"


# ---------------------------------------------------------------- checksums
def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _iban_ok(value: str) -> bool:
    compact = re.sub(r"\s", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


# ---------------------------------------------------------------- fallback
# Words that follow "password:" in ordinary prose, not secrets.
_NON_SECRET_WORDS = {
    "required", "optional", "policy", "policies", "manager", "reset",
    "change", "changed", "expires", "expired", "length", "strength",
    "field", "fields", "must", "should", "cannot", "incorrect",
    "invalid", "authentication", "protection", "recovery", "hint",
}


def _looks_like_secret(value: str) -> bool:
    """Plausible secret shape: long, or mixed letters+digits/symbols.
    Rejects dictionary words like "required" in
    "password: required or optional?" (external-review false positive)."""
    if value.lower() in _NON_SECRET_WORDS:
        return False
    if len(value) >= 12:
        return True
    has_digit = any(c.isdigit() for c in value)
    has_letter = any(c.isalpha() for c in value)
    has_symbol = any(not c.isalnum() for c in value)
    return has_letter and (has_digit or has_symbol)


_FALLBACK_PATTERNS: list[tuple[str, re.Pattern, object]] = [
    ("API_KEY", re.compile(
        r"\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}"
        r"|xox[baprs]-[A-Za-z0-9-]{10,})\b"), None),
    # GitHub fine-grained PATs and OAuth/app tokens.
    ("API_KEY", re.compile(
        r"\b(github_pat_[A-Za-z0-9_]{20,}|gh[opusr]_[A-Za-z0-9]{20,})\b"), None),
    # Stripe secret/restricted keys (live and test).
    ("API_KEY", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b"), None),
    ("PRIVATE_KEY", re.compile(
        r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        r"(?:[\s\S]{0,4000}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----)?"), None),
    ("JWT", re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), None),
    ("API_KEY", re.compile(
        r"(?i)\b(api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+]{8,})"), "secret_value"),
    ("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b"), "iban"),
    # Moroccan RIB: 24 digits. Contiguous form, or grouped form only
    # with explicit RIB/account context (grouped digit strings are
    # otherwise too ambiguous). Check digits are not validated.
    ("MOROCCAN_RIB", re.compile(r"\b\d{24}\b"), None),
    ("MOROCCAN_RIB", re.compile(
        r"(?i)\b(?:rib|compte bancaire|bank account)\b[^0-9]{0,15}"
        r"((?:\d{4}[ ]?){5}\d{4})"), "group1_digits24"),
    # Moroccan CIN: 1-2 letters + 5-6 digits, only with explicit
    # identity-card context — the bare shape matches too many codes.
    ("MOROCCAN_CIN", re.compile(
        r"(?i)\b(?:cin|carte d'identit[e\u00e9](?: nationale)?|national id)"
        r"\b[^A-Za-z0-9]{0,10}([A-Z]{1,2}\d{5,6})\b"), "group1"),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), "luhn"),
    ("PHONE_NUMBER", re.compile(
        r"(?:\+\d{1,3}[ .-]?)?(?:\(?\d{2,4}\)?[ .-]?){2,4}\d{2,4}\b"), "phone"),
]

_PERSON_PATTERN = ("PERSON", re.compile(
    r"(?i)\b(?:my name is|i am|je m'appelle|je suis)\s+"
    r"([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})"), "group1")


def _fallback_findings(text: str, redact_person_names: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    patterns = _FALLBACK_PATTERNS + ([_PERSON_PATTERN] if redact_person_names else [])
    for entity, pattern, check in patterns:
        for match in pattern.finditer(text):
            start, end, value = match.start(), match.end(), match.group(0)
            if check in ("group1", "group2", "secret_value", "group1_digits24"):
                group = 1 if check.startswith("group1") else 2
                start, end, value = match.start(group), match.end(group), match.group(group)
                if check == "secret_value" and not _looks_like_secret(value):
                    continue
                if check == "group1_digits24" and len(re.sub(r"\D", "", value)) != 24:
                    continue
            elif check == "luhn":
                digits = re.sub(r"\D", "", value)
                if not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                    continue
            elif check == "iban":
                if not _iban_ok(value):
                    continue
            elif check == "phone":
                digits = re.sub(r"\D", "", value)
                # Require an international prefix or a Moroccan-style
                # 0[5-7] mobile, to avoid redacting plain numbers/dates.
                if not (value.strip().startswith("+") or re.fullmatch(r"0[5-7]\d{8}", digits)):
                    continue
                if not (9 <= len(digits) <= 15):
                    continue
            findings.append(Finding(entity, start, end, 0.9, "fallback"))
    return findings


def _merge(findings: list[Finding]) -> list[Finding]:
    """Drop overlaps, preferring longer spans then higher scores."""
    ordered = sorted(findings, key=lambda f: (-(f.end - f.start), -f.score, f.start))
    kept: list[Finding] = []
    for finding in ordered:
        if any(finding.start < k.end and k.start < finding.end for k in kept):
            continue
        kept.append(finding)
    return sorted(kept, key=lambda f: f.start)


def _redact(text: str, findings: list[Finding]) -> str:
    out, cursor = [], 0
    for finding in findings:
        out.append(text[cursor:finding.start])
        out.append(f"<{finding.entity_type}>")
        cursor = finding.end
    out.append(text[cursor:])
    return "".join(out)


# ---------------------------------------------------------------- presidio
def _build_presidio():
    """Return (analyzer, anonymizer) or raise. Custom recognizers are
    registered for API keys; Presidio supplies email/phone/person and
    its own card/IBAN recognizers."""
    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    from presidio_anonymizer import AnonymizerEngine

    nlp_engine = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    }).create_engine()
    analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
    analyzer.registry.add_recognizer(PatternRecognizer(
        supported_entity="API_KEY",
        patterns=[
            Pattern("openai_style", r"\bsk-[A-Za-z0-9_-]{16,}\b", 0.95),
            Pattern("github_token", r"\bghp_[A-Za-z0-9]{20,}\b", 0.95),
            Pattern("aws_access_key", r"\bAKIA[A-Z0-9]{16}\b", 0.95),
            Pattern("github_fine_grained_pat", r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", 0.95),
            Pattern("stripe_key", r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b", 0.95),
        ]))
    return analyzer, AnonymizerEngine()


_PRESIDIO_ENTITIES = ["EMAIL_ADDRESS", "PHONE_NUMBER",
                      "CREDIT_CARD", "IBAN_CODE", "API_KEY"]
_ENTITY_ALIASES = {"IBAN_CODE": "IBAN"}


class DLPEngine:
    def __init__(self, presidio_enabled: bool = True,
                 redact_person_names: bool = False):
        self.redact_person_names = redact_person_names
        self._analyzer = None
        self._anonymizer = None
        self.engine_name = "fallback-regex"
        if presidio_enabled:
            try:
                self._analyzer, self._anonymizer = _build_presidio()
                self.engine_name = "presidio"
            except Exception as exc:  # ImportError, missing spaCy model, ...
                logger.warning(
                    "Presidio unavailable (%s: %s); using documented "
                    "fallback recognizers.", type(exc).__name__, exc)

    def analyse(self, text: str) -> list[Finding]:
        findings = _fallback_findings(text, self.redact_person_names)
        if self._analyzer is not None:
            try:
                entities = _PRESIDIO_ENTITIES + (
                    ["PERSON"] if self.redact_person_names else [])
                results = self._analyzer.analyze(
                    text=text, language="en", entities=entities)
                for r in results:
                    entity = _ENTITY_ALIASES.get(r.entity_type, r.entity_type)
                    if entity == "CREDIT_CARD" and not _luhn_ok(
                            re.sub(r"\D", "", text[r.start:r.end])):
                        continue
                    if entity == "IBAN" and not _iban_ok(text[r.start:r.end]):
                        continue
                    findings.append(Finding(entity, r.start, r.end, r.score, "presidio"))
            except Exception as exc:
                logger.warning("Presidio analysis failed (%s); fallback only.", exc)
        return _merge(findings)

    def redact(self, text: str) -> tuple[str, list[Finding]]:
        findings = self.analyse(text)
        if not findings:
            return text, findings
        if self._anonymizer is not None:
            try:
                from presidio_anonymizer.entities import OperatorConfig
                from presidio_analyzer import RecognizerResult
                results = [RecognizerResult(f.entity_type, f.start, f.end, f.score)
                           for f in findings]
                operators = {f.entity_type: OperatorConfig(
                    "replace", {"new_value": f"<{f.entity_type}>"}) for f in findings}
                anonymised = self._anonymizer.anonymize(
                    text=text, analyzer_results=results, operators=operators)
                return anonymised.text, findings
            except Exception as exc:
                logger.warning("Presidio anonymize failed (%s); manual redaction.", exc)
        return _redact(text, findings), findings
