"""API request/response schemas."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ChatRequest(BaseModel):
    # The server decides provider/model; clients cannot nominate a model
    # (a client-sent model name was previously logged in the audit trail
    # even though a different model actually served the request).
    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=8000)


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


class PolicyUpdate(BaseModel):
    """Partial policy update. Omitted fields keep their value; an
    explicit null is a client error (422), never silently applied —
    null thresholds previously reached the database and 500'd."""

    model_config = ConfigDict(extra="forbid")

    description: str | None = Field(default=None, max_length=500)
    block_threshold: int | None = Field(default=None, ge=1, le=100)
    review_threshold: int | None = Field(default=None, ge=0, le=100)
    redact_pii: bool | None = None
    block_on_secret: bool | None = None

    @field_validator("*", mode="before")
    @classmethod
    def _reject_nulls(cls, value):
        if value is None:
            raise ValueError("null is not an accepted value; omit the field instead")
        return value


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
    # pending | completed | error — a row is written as "pending"
    # before any provider call and finalised afterwards, so a crash
    # or provider failure can never erase the audit record.
    status: str = "completed"
    event_type: str = "chat"  # chat | policy_update
    details: dict = {}
