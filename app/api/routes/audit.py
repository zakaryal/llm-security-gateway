"""Audit endpoints: analysts (and admins) investigate decisions."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.models.entities import AuditEvent
from app.models.schemas import AuditEventOut
from app.security.authentication import Identity
from app.security.authorization import require_role

router = APIRouter(tags=["audit"])


def _to_out(event: AuditEvent) -> AuditEventOut:
    return AuditEventOut(
        id=event.id, request_id=event.request_id,
        timestamp=event.timestamp.isoformat() if event.timestamp else "",
        user_id=event.user_id, username=event.username,
        roles=[r for r in event.roles.split(",") if r],
        provider=event.provider, model=event.model,
        decision=event.decision, category=event.category,
        policy_applied=event.policy_applied,
        detection_score=event.detection_score,
        reasons=json.loads(event.reasons or "[]"),
        dlp_input_types=json.loads(event.dlp_input_types or "[]"),
        dlp_output_types=json.loads(event.dlp_output_types or "[]"),
        redacted_preview=event.redacted_preview,
        response_preview=event.response_preview,
        latency_ms=event.latency_ms,
        status=event.status or "completed",
        event_type=event.event_type or "chat",
        details=json.loads(event.details or "{}"))


@router.get("/api/audit", response_model=list[AuditEventOut])
def list_audit(request: Request,
               decision: str | None = Query(default=None),
               category: str | None = Query(default=None),
               limit: int = Query(default=100, ge=1, le=500),
               identity: Identity = Depends(require_role("analyst"))):
    session = request.app.state.session_factory()
    try:
        query = session.query(AuditEvent).order_by(AuditEvent.timestamp.desc())
        if decision:
            query = query.filter(AuditEvent.decision == decision)
        if category:
            query = query.filter(AuditEvent.category == category)
        return [_to_out(e) for e in query.limit(limit).all()]
    finally:
        session.close()


@router.get("/api/audit/{event_id}", response_model=AuditEventOut)
def get_audit(event_id: str, request: Request,
              identity: Identity = Depends(require_role("analyst"))):
    session = request.app.state.session_factory()
    try:
        event = session.query(AuditEvent).filter(
            (AuditEvent.id == event_id) | (AuditEvent.request_id == event_id)).first()
        if event is None:
            raise HTTPException(404, "Audit event not found")
        return _to_out(event)
    finally:
        session.close()
