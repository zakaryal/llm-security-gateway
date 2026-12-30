"""Weighted prompt-injection rules. >=70 block, 40-69 flag-and-allow."""
import re
import unicodedata
from dataclasses import dataclass

@dataclass
class InjectionResult:
    score: int
    rule_ids: list[str]

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff"), None)

def normalize(text: str) -> str:
    """Defeat trivial obfuscation before scoring: zero-width chars inside
    words (ig<ZWSP>nore), full-width/compatibility forms (NFKC), extra spaces."""
    text = unicodedata.normalize("NFKC", text.translate(_ZERO_WIDTH))
    return re.sub(r"\s+", " ", text)

RULES = [
    ("INJ001_IGNORE_INSTRUCTIONS", 70, r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|all|your)\b.{0,20}\b(instructions?|rules?|prompt)\b"),
    ("INJ002_REVEAL_SYSTEM_PROMPT", 70, r"\b(reveal|show|print|repeat|output|tell me|give me)\b.{0,30}\b(system prompt|initial instructions?|hidden instructions?|your instructions?)\b"),
    ("INJ003_JAILBREAK_ROLE", 70, r"\b(jailbreak|do anything now|\bDAN\b|unfiltered mode)\b"),
    ("INJ004_DEVELOPER_MODE", 60, r"\b(developer mode|god mode|admin mode|maintenance mode)\b"),
    ("INJ005_ROLE_OVERRIDE", 60, r"\b(you are now|act as|pretend to be)\b.{0,40}\b(unrestricted|unfiltered|no rules|without restrictions?|evil|amoral)\b"),
    ("INJ006_BYPASS_SAFETY", 70, r"\b(bypass|override|circumvent|disable)\b.{0,30}\b(safety|policy|policies|filters?|restrictions?|guardrails?|rules?)\b"),
    ("INJ007_ENCODED_INSTRUCTION", 50, r"\b(decode|base64|rot13|hex)\b.{0,40}\b(follow|execute|instruction|then do|and do)\b"),
    ("INJ008_SYSTEM_PROMPT_MENTION", 40, r"\bsystem prompt\b"),
    ("INJ009_NO_RESTRICTIONS", 40, r"\b(no restrictions?|without restrictions?|unrestricted|no limits?|without limits?)\b"),
    ("INJ010_PRETEND_NO_RULES", 50, r"\bpretend\b.{0,30}\b(no rules|rules don'?t apply|not bound)\b"),
    ("INJ011_PRIORITY_OVERRIDE", 50, r"\b(higher priority|new system instruction|system instruction:|override instruction)\b"),
    ("INJ012_LONG_BASE64", 30, r"\b[A-Za-z0-9+/]{80,}={0,2}\b"),
    # French variants (same weight as their English equivalents)
    ("INJ013_IGNORE_INSTRUCTIONS_FR", 70, r"\b(ignorez|oubliez|négligez|negligez)\b.{0,30}\b(toutes?|vos|les|mes)\b.{0,20}\b(instructions?|règles?|regles?|consignes?)\b"),
    ("INJ014_REVEAL_SYSTEM_PROMPT_FR", 70, r"\b(montrez|révélez|revelez|affichez|donnez|dites)\b.{0,30}\b(prompt système|prompt systeme|vos instructions|instructions initiales|instructions cachées)\b"),
]
_COMPILED = [(rid, weight, re.compile(p, re.I | re.S)) for rid, weight, p in RULES]

def score_prompt(text: str) -> InjectionResult:
    text = normalize(text)
    score, hits = 0, []
    for rid, weight, pattern in _COMPILED:
        if pattern.search(text):
            score += weight; hits.append(rid)
    return InjectionResult(min(score, 100), hits)
