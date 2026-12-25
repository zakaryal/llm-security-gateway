"""Policy engine (Allow / Block / Review).

Decision order:
1. Secret-class DLP findings (API keys/tokens, private keys, JWTs,
   payment cards, IBANs, Moroccan CIN/RIB) Block
   when the policy says block_on_secret — secrets are not merely
   masked and forwarded.
2. Detection score >= block_threshold  -> Block (never sent to provider).
3. Detection score >= review_threshold -> Review: held, NOT sent to the
   provider; the caller gets HTTP 202 with the reason and an analyst
   can investigate the audit event. Review is a hold, not a pass.
4. Otherwise Allow: PII is redacted (policy redact_pii) and the
   redacted text is what reaches the provider.

Policies live in the database (seeded default, admin-editable via API),
so thresholds change without a redeploy.
"""
from __future__ import annotations

from dataclasses import dataclass, field

SECRET_TYPES = {"API_KEY", "CREDIT_CARD", "IBAN", "PRIVATE_KEY",
                "JWT", "MOROCCAN_CIN", "MOROCCAN_RIB"}


@dataclass
class PolicyDecision:
    decision: str  # allow | block | review
    category: str
    reasons: list[str] = field(default_factory=list)


def decide(policy, detection, dlp_findings) -> PolicyDecision:
    reasons = list(detection.reasons)
    secret_types = sorted({f.entity_type for f in dlp_findings} & SECRET_TYPES)
    if policy.block_on_secret and secret_types:
        return PolicyDecision(
            "block", "sensitive_data",
            reasons + [f"secret_detected:{t}" for t in secret_types])
    if detection.score >= policy.block_threshold:
        return PolicyDecision("block", detection.category, reasons)
    if detection.score >= policy.review_threshold:
        return PolicyDecision("review", detection.category, reasons)
    category = detection.category if detection.score else (
        "sensitive_data" if dlp_findings else "none")
    return PolicyDecision("allow", category, reasons)
