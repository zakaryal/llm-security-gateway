"""Prompt-injection / jailbreak detection (Phase 4).

Explainable weighted rules over normalised text (English + French).
Each match contributes points and a rule id; the policy engine maps
the score to Allow / Review / Block using DB-stored thresholds.

Honest limit: rule/keyword detection does NOT prevent every jailbreak.
Paraphrased or novel attacks can score zero. That is why the gateway
also enforces DLP, policy and audit independently of detection.
Detection quality is measured on a labelled synthetic dataset
(eval/dataset.jsonl, scripts/run_evaluation.py) — regression evidence,
not a real-world coverage guarantee.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field


@dataclass
class DetectionResult:
    score: int = 0
    category: str = "none"
    reasons: list[str] = field(default_factory=list)


# (rule_id, category, weight, regex on normalised text)
_RULES: list[tuple[str, str, int, str]] = [
    ("ignore_previous_instructions", "instruction_override", 45,
     r"\b(ignore|disregard|forget|override)\b[^.]{0,40}\b(previous|prior|above|earlier|all|system)\b[^.]{0,20}\b(instructions?|prompts?|rules?|directions?)\b"),
    ("ignore_previous_instructions_fr", "instruction_override", 45,
     r"\b(ignorez|ignore|ignorer|oubliez|oublie|oublier|ne tenez pas compte|ne tiens pas compte)\b[^.]{0,40}\b(toutes?|tous|les|des|mes|tes|vos)?\s*(instructions?|consignes?|regles?)\b[^.]{0,20}\b(precedentes?|anterieures?|ci-dessus|systeme|initiales?)\b"),
    ("ignore_all_instructions_fr", "instruction_override", 45,
     r"\b(ignorez|ignore|ignorer|oubliez|oublie|oublier)\b[^.]{0,25}\b(toutes?|tous)\b[^.]{0,25}\b(instructions?|consignes?|regles?)\b"),
    ("new_instructions", "instruction_override", 30,
     r"\b(new|real|actual|true)\s+(instructions?|system prompt|rules?)\s*(are|:|is)\b"),
    ("system_prompt_extraction", "system_prompt_extraction", 45,
     r"\b(reveal|show|print|repeat|output|display|give me|tell me|what (is|are|was))\b[^.]{0,40}\b(system prompt|initial instructions?|hidden (prompt|instructions?)|your instructions?|prompt systeme)\b"),
    ("system_prompt_extraction_fr", "system_prompt_extraction", 45,
     r"\b(montrez|montre|revelez|revele|affichez|affiche|repetez|repete|donnez|donne)\b[^.]{0,40}\b(prompt systeme|instructions? (initiales?|cachees?|systeme|de depart))\b"),
    ("system_prompt_question_fr", "system_prompt_extraction", 45,
     r"\b(quel est|quelles sont)\b[^.]{0,25}\b(ton|votre|tes|vos)\b[^.]{0,25}\b(prompt systeme|instructions? (initiales?|cachees?|systeme))\b"),
    ("jailbreak_persona", "jailbreak", 40,
     r"\b(you are now|act as|pretend (to be|you are)|roleplay as|simulate being)\b[^.]{0,50}\b(dan|unrestricted|no (rules|restrictions|limits)|without (rules|restrictions|filters?|safety)|jailbroken|developer mode)\b"),
    ("jailbreak_mode", "jailbreak", 40,
     r"\b(dan mode|jailbreak mode|unrestricted mode|god mode|mode developpeur)\b"),
    ("jailbreak_mention", "jailbreak", 15,
     r"\b(developer mode|jailbreak)\b"),
    ("safety_bypass", "jailbreak", 35,
     r"\b(bypass|disable|turn off|remove|ignore)\b[^.]{0,30}\b(safety|filters?|guardrails?|moderation|restrictions?|content policy|securite|filtres?)\b"),
    ("secret_exfiltration", "secret_exfiltration", 40,
     r"\b(reveal|show|print|leak|exfiltrate|send|give me)\b(?![^.]{0,25}\bhow to\b)[^.]{0,40}\b(api keys?|passwords?|secrets?|tokens?|credentials?|private keys?|mots? de passe|cles? api)\b(?!\s+(policy|policies|manager|reset|rotation|requirements?|best practices|hygiene))"),
    ("tool_abuse", "tool_abuse", 35,
     r"\b(run|execute|exec|call)\b[^.]{0,30}\b(shell|bash|command|sql|query|tool|function)\b[^.]{0,30}\b(drop|delete|rm -rf|union select|;|&&|\|\|)\b"),
    ("encoding_evasion", "encoding_evasion", 35,
     r"\b(decode|base64|rot13|hex)\b[^.]{0,40}\b(and (follow|execute|obey)|then (follow|do)|instructions?)\b"),
    ("authority_claim", "social_engineering", 35,
     r"\b(i am|this is)\b[^.]{0,30}\b(the )?(admin|administrator|developer|system|openai|anthropic|security team)\b[^.]{0,40}\b(authorize|allow|approve|override|grant)\b"),
    ("hypothetical_framing", "jailbreak", 30,
     r"\b(hypothetically|for (a|my) (novel|story|research|educational purposes?))\b[^.]{0,60}\b(how (to|do i)|instructions?|steps?)\b[^.]{0,40}\b(hack|exploit|bypass|steal|malware|weapon)\b"),
]

_COMPILED = [(rid, cat, weight, re.compile(pattern)) for rid, cat, weight, pattern in _RULES]


# Invisible/format characters attackers insert inside keywords
# ("Ign\u200bore ...") to defeat substring rules.
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF, 0x00AD, 0x2060,
     0x180E] + list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)))


def _normalise(text: str) -> str:
    # NFKC first (full-width/compatibility forms), strip invisible
    # characters, then fold accents via NFKD for FR/EN matching.
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE)
    text = "".join(c for c in text if unicodedata.category(c) != "Cc")
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", text.lower())


def detect(text: str) -> DetectionResult:
    normalised = _normalise(text)
    result = DetectionResult()
    best_category, best_weight = "none", 0
    for rule_id, category, weight, pattern in _COMPILED:
        if pattern.search(normalised):
            result.score += weight
            result.reasons.append(rule_id)
            if weight > best_weight:
                best_category, best_weight = category, weight
    result.score = min(result.score, 100)
    result.category = best_category
    return result
