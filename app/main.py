"""LLM Security Gateway — FastAPI application factory.

Pipeline: OIDC auth + RBAC -> prompt-injection inspection -> input
DLP -> policy engine (Allow/Block/Review) -> provider adapter ->
response DLP -> audit logging. See README.md for the full picture.
"""
from __future__ import annotations

import logging

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import audit, chat, policies
from app.config import Settings
from app.database.session import Base, make_engine, make_session_factory
from app.models.entities import AuditEvent, Policy  # noqa: F401  (register tables)
from app.providers.llm_provider import build_provider
from app.security.authentication import Identity, get_identity
from app.security.dlp import DLPEngine
from app.services.gateway_service import GatewayService, ensure_default_policy

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.validate()  # fail closed: OIDC default needs full config

    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    session_factory = make_session_factory(engine)
    session = session_factory()
    try:
        ensure_default_policy(session)
    finally:
        session.close()

    dlp_engine = DLPEngine(presidio_enabled=settings.presidio_enabled,
                           redact_person_names=settings.dlp_redact_person_names)
    provider = build_provider(settings)

    app = FastAPI(title="LLM Security Gateway", version="1.0.0")
    app.state.settings = settings
    app.state.session_factory = session_factory
    app.state.dlp_engine = dlp_engine
    app.state.gateway = GatewayService(settings, dlp_engine, provider)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT"],
        allow_headers=["Authorization", "Content-Type"])

    @app.get("/health")
    def health(request: Request):
        return {
            "status": "ok",
            "auth_mode": settings.auth_mode,
            "provider": provider.name,
            "model": provider.model,
            "dlp_engine": dlp_engine.engine_name,
        }

    @app.get("/api/me")
    def me(identity: Identity = Depends(get_identity)):
        return {"user_id": identity.user_id, "username": identity.username,
                "roles": sorted(identity.roles)}

    app.include_router(chat.router)
    app.include_router(audit.router)
    app.include_router(policies.router)
    return app


app = None  # created lazily by uvicorn factory mode or __main__ below


def _build_app() -> FastAPI:
    return create_app()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(_build_app(), host="127.0.0.1", port=8000)
