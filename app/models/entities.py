"""Database entities: policies and security audit events."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.session import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Policy(Base):
    __tablename__ = "policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    # Prompt-detection score bands: >= block -> Block, >= review -> Review.
    block_threshold: Mapped[int] = mapped_column(Integer, default=60)
    review_threshold: Mapped[int] = mapped_column(Integer, default=30)
    redact_pii: Mapped[bool] = mapped_column(Boolean, default=True)
    # Secrets (API keys, payment cards, IBANs) block instead of redact.
    block_on_secret: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class AuditEvent(Base):
    """One row per chat request (plus policy-change events). Stores
    redacted previews only — raw sensitive prompts are never written
    here or to normal logs.

    Audit integrity: the row is inserted with status="pending" BEFORE
    any provider call and updated to "completed"/"error" afterwards.
    A provider failure, a database-hostile payload or a crash can
    therefore never produce a served request with no audit record —
    at worst a visibly unfinished "pending" row remains."""

    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    request_id: Mapped[str] = mapped_column(String(36), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    user_id: Mapped[str] = mapped_column(String(128), index=True)
    username: Mapped[str] = mapped_column(String(128), default="")
    roles: Mapped[str] = mapped_column(String(256), default="")  # comma-joined
    provider: Mapped[str] = mapped_column(String(64), default="")
    model: Mapped[str] = mapped_column(String(128), default="")
    decision: Mapped[str] = mapped_column(String(16), index=True)  # allow|block|review|error|rejected|policy_update
    status: Mapped[str] = mapped_column(String(16), default="completed", index=True)  # pending|completed|error
    event_type: Mapped[str] = mapped_column(String(32), default="chat", index=True)  # chat|policy_update
    details: Mapped[str] = mapped_column(Text, default="{}")  # JSON: policy old->new, error type, ...
    category: Mapped[str] = mapped_column(String(64), default="none", index=True)
    policy_applied: Mapped[str] = mapped_column(String(64), default="default")
    detection_score: Mapped[int] = mapped_column(Integer, default=0)
    reasons: Mapped[str] = mapped_column(Text, default="[]")  # JSON list of rule ids
    dlp_input_types: Mapped[str] = mapped_column(Text, default="[]")  # JSON list
    dlp_output_types: Mapped[str] = mapped_column(Text, default="[]")  # JSON list
    redacted_preview: Mapped[str] = mapped_column(Text, default="")
    response_preview: Mapped[str] = mapped_column(Text, default="")
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
