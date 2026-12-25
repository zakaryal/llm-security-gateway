"""Chat pipeline orchestration.

Order per request: prompt-injection detection -> input DLP ->
policy decision (Allow/Block/Review) -> audit row written as
"pending" -> provider (Allow only, with redacted text) -> response
DLP -> audit row finalised.

Audit integrity (external-review fix): the audit row exists BEFORE
any provider call. Previously the row was written only after the
provider answered, so a payload the database rejected (e.g. a NUL
byte, which PostgreSQL refuses in text columns, or an over-long
client-supplied model name) produced a served request, an HTTP 500
and NO audit record. Now: NUL bytes are rejected with 422 before
anything else (and that rejection is audited), the model is chosen
and logged by the server only, provider failures finalise the row
as status="error", and any unexpected exception still leaves the
pending row behind as evidence.
"""
from __future__ import annotations

import json
import time
import uuid

from app.models.entities import AuditEvent, Policy
from app.providers.llm_provider import ProviderError
from app.security import policy_engine, prompt_detection

DEFAULT_POLICY = dict(
    name="default",
    description="Seeded default: block score >=60, review >=30, "
                "redact PII, block secrets.",
    block_threshold=60, review_threshold=30,
    redact_pii=True, block_on_secret=True)


class InvalidMessageError(Exception):
    """Message rejected before processing (HTTP 422). Already audited."""


def ensure_default_policy(session) -> Policy:
    policy = session.query(Policy).filter_by(name="default").first()
    if policy is None:
        policy = Policy(**DEFAULT_POLICY)
        session.add(policy)
        session.commit()
        session.refresh(policy)
    return policy


def get_active_policy(session) -> Policy:
    return ensure_default_policy(session)


def _clip(value: str, limit: int) -> str:
    """Never let an over-long identity field break the audit insert."""
    return (value or "")[:limit]


class GatewayService:
    def __init__(self, settings, dlp_engine, provider):
        self.settings = settings
        self.dlp = dlp_engine
        self.provider = provider

    def _new_event(self, request_id, identity, **fields) -> AuditEvent:
        return AuditEvent(
            request_id=request_id,
            user_id=_clip(identity.user_id, 128),
            username=_clip(identity.username, 128),
            roles=_clip(",".join(sorted(identity.roles)), 256),
            **fields)

    def handle_chat(self, session, identity, message: str) -> dict:
        started = time.perf_counter()
        request_id = str(uuid.uuid4())
        policy = get_active_policy(session)

        # PostgreSQL refuses NUL bytes in text columns; a NUL in the
        # message previously reached the provider and then killed the
        # audit insert. Reject up front — and audit the rejection.
        if "\x00" in message:
            cleaned = message.replace("\x00", "")
            redacted_preview, _ = self.dlp.redact(cleaned)
            event = self._new_event(
                request_id, identity,
                provider="none (rejected)", model="",
                decision="rejected", status="completed",
                category="invalid_input", policy_applied=policy.name,
                detection_score=0, reasons=json.dumps(["nul_byte_in_message"]),
                dlp_input_types="[]", dlp_output_types="[]",
                redacted_preview=redacted_preview[:300], response_preview="",
                latency_ms=round((time.perf_counter() - started) * 1000, 2))
            session.add(event)
            session.commit()
            raise InvalidMessageError("Message contains NUL bytes")

        detection = prompt_detection.detect(message)
        redacted_input, input_findings = self.dlp.redact(message)
        if not policy.redact_pii:
            # Policy chose not to redact ordinary PII; secrets still
            # block below. Preview stays redacted regardless.
            provider_input = message
        else:
            provider_input = redacted_input

        outcome = policy_engine.decide(policy, detection, input_findings)
        # Server decides and logs the actual provider/model. Clients
        # cannot nominate a model name into the audit trail.
        model_name = _clip(self.provider.model, 128)
        if outcome.decision == "allow":
            provider_name = self.provider.name
        elif outcome.decision == "review":
            provider_name = "none (held for review)"
        else:
            provider_name = "none (blocked)"

        # 1) Audit row first, as "pending", committed before the
        #    provider is called.
        event = self._new_event(
            request_id, identity,
            provider=_clip(provider_name, 64), model=model_name,
            decision=outcome.decision, status="pending",
            category=outcome.category, policy_applied=policy.name,
            detection_score=detection.score,
            reasons=json.dumps(outcome.reasons),
            dlp_input_types=json.dumps(
                sorted({f.entity_type for f in input_findings})),
            dlp_output_types="[]",
            redacted_preview=redacted_input[:300], response_preview="",
            latency_ms=0.0)
        session.add(event)
        session.commit()

        # 2) Provider call (Allow only). Failures finalise the row as
        #    an audited error instead of vanishing.
        reply, output_findings = None, []
        try:
            if outcome.decision == "allow":
                raw_reply = self.provider.complete(provider_input)
                reply, output_findings = self.dlp.redact(raw_reply)
            elif outcome.decision == "review":
                reply = ("Your request was flagged for security review and was "
                         "not sent to the model. An analyst can investigate it "
                         f"under request id {request_id}.")
        except ProviderError as exc:
            event.decision = "error"
            event.status = "error"
            event.category = "provider_error"
            event.details = json.dumps({"error": str(exc)[:300]})
            event.reasons = json.dumps(outcome.reasons + ["provider_error"])
            event.latency_ms = round((time.perf_counter() - started) * 1000, 2)
            session.commit()
            raise
        except Exception as exc:  # never leave a served request unaudited
            session.rollback()
            event = session.get(AuditEvent, event.id)
            if event is not None:
                event.decision = "error"
                event.status = "error"
                event.category = "internal_error"
                event.details = json.dumps({"error_type": type(exc).__name__})
                event.latency_ms = round(
                    (time.perf_counter() - started) * 1000, 2)
                session.commit()
            raise

        # 3) Finalise the audit row with the outcome.
        event.status = "completed"
        event.dlp_output_types = json.dumps(
            sorted({f.entity_type for f in output_findings}))
        event.response_preview = (reply or "")[:300]
        event.latency_ms = round((time.perf_counter() - started) * 1000, 2)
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
