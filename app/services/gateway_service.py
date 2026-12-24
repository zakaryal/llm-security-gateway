"""Chat pipeline orchestration.

Order per request: prompt-injection detection -> input DLP ->
policy decision (Allow/Block/Review) -> provider (Allow only, with
redacted text) -> response DLP -> audit event (always, redacted
previews only).
"""
from __future__ import annotations

import json
import time
import uuid

from app.models.entities import AuditEvent, Policy
from app.security import policy_engine, prompt_detection

DEFAULT_POLICY = dict(
    name="default",
    description="Seeded default: block score >=60, review >=30, "
                "redact PII, block secrets.",
    block_threshold=60, review_threshold=30,
    redact_pii=True, block_on_secret=True, enabled=True)


def ensure_default_policy(session) -> Policy:
    policy = session.query(Policy).filter_by(name="default").first()
    if policy is None:
        policy = Policy(**DEFAULT_POLICY)
        session.add(policy)
        session.commit()
        session.refresh(policy)
    return policy


def get_active_policy(session) -> Policy:
    policy = (session.query(Policy)
              .filter_by(name="default", enabled=True).first())
    return policy or ensure_default_policy(session)


class GatewayService:
    def __init__(self, settings, dlp_engine, provider):
        self.settings = settings
        self.dlp = dlp_engine
        self.provider = provider

    def handle_chat(self, session, identity, message: str, model: str | None) -> dict:
        started = time.perf_counter()
        request_id = str(uuid.uuid4())
        policy = get_active_policy(session)

        detection = prompt_detection.detect(message)
        redacted_input, input_findings = self.dlp.redact(message)
        if not policy.redact_pii:
            # Policy chose not to redact ordinary PII; secrets still
            # block below. Preview stays redacted regardless.
            provider_input = message
        else:
            provider_input = redacted_input

        outcome = policy_engine.decide(policy, detection, input_findings)
        reply, output_findings = None, []
        provider_name = self.provider.name
        model_name = model or self.provider.model

        if outcome.decision == "allow":
            raw_reply = self.provider.complete(provider_input)
            reply, output_findings = self.dlp.redact(raw_reply)
        elif outcome.decision == "review":
            reply = ("Your request was flagged for security review and was "
                     "not sent to the model. An analyst can investigate it "
                     f"under request id {request_id}.")
            provider_name = "none (held for review)"
        else:  # block
            provider_name = "none (blocked)"

        latency_ms = (time.perf_counter() - started) * 1000
        event = AuditEvent(
            request_id=request_id,
            user_id=identity.user_id,
            username=identity.username,
            roles=",".join(sorted(identity.roles)),
            provider=provider_name,
            model=model_name,
            decision=outcome.decision,
            category=outcome.category,
            policy_applied=policy.name,
            detection_score=detection.score,
            reasons=json.dumps(outcome.reasons),
            dlp_input_types=json.dumps(sorted({f.entity_type for f in input_findings})),
            dlp_output_types=json.dumps(sorted({f.entity_type for f in output_findings})),
            redacted_preview=redacted_input[:300],
            response_preview=(reply or "")[:300],
            latency_ms=round(latency_ms, 2))
        session.add(event)
        session.commit()

        return {
            "request_id": request_id,
            "decision": outcome.decision,
            "reply": reply,
            "category": outcome.category,
            "detection_score": detection.score,
            "reasons": outcome.reasons,
            "policy_applied": policy.name,
            "dlp_input_types": sorted({f.entity_type for f in input_findings}),
            "dlp_output_types": sorted({f.entity_type for f in output_findings}),
            "provider": provider_name,
            "model": model_name,
        }
