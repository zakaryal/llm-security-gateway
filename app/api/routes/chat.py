"""Chat endpoint: authenticated users chat through the gateway."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from app.models.schemas import ChatRequest, ChatResponse
from app.providers.llm_provider import ProviderError
from app.security.authentication import Identity
from app.security.authorization import require_role
from app.services.gateway_service import InvalidMessageError

router = APIRouter(tags=["chat"])


@router.post("/api/chat", response_model=ChatResponse)
def chat(payload: ChatRequest, request: Request,
         identity: Identity = Depends(require_role("user"))):
    session = request.app.state.session_factory()
    try:
        result = request.app.state.gateway.handle_chat(
            session, identity, payload.message)
    except InvalidMessageError as exc:
        raise HTTPException(422, str(exc))
    except ProviderError as exc:
        raise HTTPException(502, str(exc))
    finally:
        session.close()
    if result["decision"] == "block":
        # 403 with the full decision shape so clients can show why.
        return JSONResponse(status_code=403, content={
            "detail": "Request blocked by security policy", **result})
    if result["decision"] == "review":
        return JSONResponse(status_code=202, content=result)
    return result
