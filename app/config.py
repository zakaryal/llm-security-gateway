"""Runtime configuration, read from environment variables only.

Auth fails closed: the default mode is OIDC and the gateway refuses to
start without a complete OIDC configuration. Dev-token mode is an
explicit local-only opt-in (AUTH_MODE=dev) and requires an
operator-supplied secret of at least 32 characters. There is no
built-in secret anywhere in this codebase.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass

logger = logging.getLogger("gateway.config")

_PLACEHOLDER_SECRETS = {
    "change-me", "changeme", "secret", "dev-secret",
    "dev-only-insecure-secret-change-me",
}


@dataclass(frozen=True)
class Settings:
    auth_mode: str = "oidc"
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str = ""
    oidc_client_id: str = "llm-gateway-frontend"
    dev_jwt_secret: str = ""
    database_url: str = "sqlite:///./gateway.db"
    provider: str = "mock"  # "mock" (default, labelled) or "openai-compatible"
    provider_base_url: str = ""
    provider_api_key: str = ""
    provider_model: str = "mock-llm"
    cors_origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173")
    presidio_enabled: bool = True
    # Person names are not redacted by default (see app/security/dlp.py).
    dlp_redact_person_names: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        origins = os.getenv("CORS_ORIGINS", "")
        return cls(
            auth_mode=os.getenv("AUTH_MODE", "oidc").strip().lower() or "oidc",
            oidc_issuer=os.getenv("OIDC_ISSUER", "").strip(),
            oidc_audience=os.getenv("OIDC_AUDIENCE", "").strip(),
            oidc_jwks_url=os.getenv("OIDC_JWKS_URL", "").strip(),
            oidc_client_id=os.getenv("OIDC_CLIENT_ID", "llm-gateway-frontend").strip(),
            dev_jwt_secret=os.getenv("DEV_JWT_SECRET", ""),
            database_url=os.getenv("DATABASE_URL", "sqlite:///./gateway.db"),
            provider=os.getenv("LLM_PROVIDER", "mock").strip().lower(),
            provider_base_url=os.getenv("LLM_PROVIDER_BASE_URL", "").strip(),
            provider_api_key=os.getenv("LLM_PROVIDER_API_KEY", ""),
            provider_model=os.getenv("LLM_PROVIDER_MODEL", "mock-llm").strip(),
            cors_origins=tuple(o.strip() for o in origins.split(",") if o.strip())
            or ("http://localhost:5173", "http://127.0.0.1:5173"),
            presidio_enabled=os.getenv("PRESIDIO_ENABLED", "true").strip().lower()
            not in {"0", "false", "no"},
            dlp_redact_person_names=os.getenv(
                "DLP_REDACT_PERSON_NAMES", "false").strip().lower()
            in {"1", "true", "yes"},
        )

    def validate(self) -> None:
        if self.auth_mode not in {"oidc", "dev"}:
            raise RuntimeError(
                f"AUTH_MODE must be 'oidc' or 'dev', got {self.auth_mode!r}")
        if self.auth_mode == "oidc":
            missing = [name for name, value in (
                ("OIDC_ISSUER", self.oidc_issuer),
                ("OIDC_AUDIENCE", self.oidc_audience),
                ("OIDC_JWKS_URL", self.oidc_jwks_url),
            ) if not value]
            if missing:
                raise RuntimeError(
                    "AUTH_MODE=oidc (the default) requires: " + ", ".join(missing)
                    + ". For local development without Keycloak set AUTH_MODE=dev "
                      "and DEV_JWT_SECRET (32+ characters) explicitly.")
        if self.auth_mode == "dev":
            secret = self.dev_jwt_secret
            if len(secret) < 32 or secret.strip().lower() in _PLACEHOLDER_SECRETS:
                raise RuntimeError(
                    "AUTH_MODE=dev requires DEV_JWT_SECRET of at least 32 "
                    "characters, supplied by the operator (no built-in secret).")
            logger.warning(
                "AUTH_MODE=dev: HS256 dev tokens enabled. LOCAL DEVELOPMENT "
                "ONLY — never run this mode outside your own machine.")
        if self.provider not in {"mock", "openai-compatible"}:
            raise RuntimeError(
                f"LLM_PROVIDER must be 'mock' or 'openai-compatible', got {self.provider!r}")
        if self.provider == "openai-compatible" and not (
                self.provider_base_url and self.provider_api_key):
            raise RuntimeError(
                "LLM_PROVIDER=openai-compatible requires LLM_PROVIDER_BASE_URL "
                "and LLM_PROVIDER_API_KEY.")
