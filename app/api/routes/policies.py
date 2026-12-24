"""Policy endpoints: admins manage policies; analysts may view."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request

from app.models.entities import Policy
from app.models.schemas import PolicyOut, PolicyUpdate
from app.security.authentication import Identity
from app.security.authorization import require_role
from app.services.gateway_service import ensure_default_policy

router = APIRouter(tags=["policies"])


def _to_out(policy: Policy) -> PolicyOut:
    return PolicyOut(
        name=policy.name, description=policy.description,
        block_threshold=policy.block_threshold,
        review_threshold=policy.review_threshold,
        redact_pii=policy.redact_pii,
        block_on_secret=policy.block_on_secret,
        enabled=policy.enabled)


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
        for field, value in updates.items():
            setattr(policy, field, value)
        if policy.review_threshold > policy.block_threshold:
            session.rollback()
            raise HTTPException(
                422, "review_threshold must be <= block_threshold")
        session.commit()
        session.refresh(policy)
        return _to_out(policy)
    finally:
        session.close()
