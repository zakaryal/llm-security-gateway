"""Policy endpoints: admins manage policies; analysts may view.

Every policy change is audit-logged with the actor and the old -> new
values, in the same transaction as the change itself. An admin can
still disable secret blocking or PII redaction — but never silently.
"""
from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request

from app.models.entities import AuditEvent, Policy
from app.models.schemas import PolicyOut, PolicyUpdate
from app.security.authentication import Identity
from app.security.authorization import require_role
from app.services.gateway_service import ensure_default_policy

router = APIRouter(tags=["policies"])

_POLICY_FIELDS = ("description", "block_threshold", "review_threshold",
                  "redact_pii", "block_on_secret")


def _to_out(policy: Policy) -> PolicyOut:
    return PolicyOut(
        name=policy.name, description=policy.description,
        block_threshold=policy.block_threshold,
        review_threshold=policy.review_threshold,
        redact_pii=policy.redact_pii,
        block_on_secret=policy.block_on_secret)


@router.get("/api/policies", response_model=list[PolicyOut])
def list_policies(request: Request,
                  identity: Identity = Depends(require_role("analyst"))):
    session = request.app.state.session_factory()
    try:
        ensure_default_policy(session)
        return [_to_out(p) for p in session.query(Policy).all()]
    finally:
        session.close()


@router.put("/api/policies/{name}", response_model=PolicyOut)
def update_policy(name: str, payload: PolicyUpdate, request: Request,
                  identity: Identity = Depends(require_role("admin"))):
    session = request.app.state.session_factory()
    try:
        policy = session.query(Policy).filter_by(name=name).first()
        if policy is None:
            raise HTTPException(404, "Policy not found")
        updates = payload.model_dump(exclude_unset=True)
        old_values = {field: getattr(policy, field) for field in _POLICY_FIELDS}
        for field, value in updates.items():
            setattr(policy, field, value)
        if policy.review_threshold > policy.block_threshold:
            session.rollback()
            raise HTTPException(
                422, "review_threshold must be <= block_threshold")
        changes = {
            field: {"old": old_values[field], "new": updates[field]}
            for field in updates if old_values[field] != updates[field]
        }
        session.add(AuditEvent(
            request_id=str(uuid.uuid4()),
            user_id=identity.user_id[:128],
            username=identity.username[:128],
            roles=",".join(sorted(identity.roles))[:256],
            provider="none (policy change)", model="",
            decision="policy_update", status="completed",
            event_type="policy_update",
            category="policy_change", policy_applied=policy.name,
            detection_score=0, reasons=json.dumps(["policy_updated"]),
            dlp_input_types="[]", dlp_output_types="[]",
            redacted_preview=(
                f"Policy '{policy.name}' updated by {identity.username}: "
                + (", ".join(sorted(changes)) or "no effective change"))[:300],
            response_preview="",
            details=json.dumps({"changes": changes}),
            latency_ms=0.0))
        session.commit()
        session.refresh(policy)
        return _to_out(policy)
    finally:
        session.close()
