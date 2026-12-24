"""API request/response schemas."""
from __future__ import annotations

from pydantic import BaseModel, Field


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    model: str | None = None


class ChatResponse(BaseModel):
    request_id: str
    decision: str  # allow | review (block is HTTP 403 with this shape in detail)
    reply: str | None
    category: str
    detection_score: int
    reasons: list[str]
    policy_applied: str
    dlp_input_types: list[str]
    dlp_output_types: list[str]
    provider: str
    model: str


class PolicyOut(BaseModel):
    name: str
    description: str
    block_threshold: int
    review_threshold: int
    redact_pii: bool
    block_on_secret: bool
    enabled: bool


class PolicyUpdate(BaseModel):
    description: str | None = None
    block_threshold: int | None = Field(default=None, ge=1, le=100)
    review_threshold: int | None = Field(default=None, ge=0, le=100)
    redact_pii: bool | None = None
    block_on_secret: bool | None = None
    enabled: bool | None = None


class AuditEventOut(BaseModel):
    id: str
    request_id: str
    timestamp: str
    user_id: str
    username: str
    roles: list[str]
    provider: str
    model: str
    decision: str
    category: str
    policy_applied: str
    detection_score: int
    reasons: list[str]
    dlp_input_types: list[str]
    dlp_output_types: list[str]
    redacted_preview: str
    response_preview: str
    latency_ms: float
