"""Token verification. The backend never trusts frontend role checks.

OIDC mode (default): RS256/ES256 tokens verified against the Keycloak
JWKS, with issuer and audience checked. HS256 tokens are rejected
before any JWKS lookup, so a dev token can never work in OIDC mode.

Dev mode (explicit opt-in, local only): HS256 tokens signed with the
operator-supplied DEV_JWT_SECRET. See scripts/mint_dev_token.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import jwt
from fastapi import HTTPException, Request

KNOWN_ROLES = {"user", "analyst", "admin"}


@dataclass
class Identity:
    user_id: str
    username: str
    roles: set[str] = field(default_factory=set)


def _extract_roles(claims: dict, client_id: str) -> set[str]:
    roles: set[str] = set()
    realm = claims.get("realm_access") or {}
    roles.update(realm.get("roles") or [])
    resource = claims.get("resource_access") or {}
    client = resource.get(client_id) or {}
    roles.update(client.get("roles") or [])
    direct = claims.get("roles") or []
    if isinstance(direct, list):
        roles.update(direct)
    return {str(r).lower() for r in roles} & KNOWN_ROLES


def _identity_from_claims(claims: dict, client_id: str) -> Identity:
    return Identity(
        user_id=str(claims.get("sub", "")),
        username=str(claims.get("preferred_username") or claims.get("name") or ""),
        roles=_extract_roles(claims, client_id),
    )


def verify_token(token: str, settings) -> Identity:
    """Raise HTTPException(401) on any verification failure."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid token")
    alg = header.get("alg", "")

    if settings.auth_mode == "dev":
        if alg != "HS256":
            raise HTTPException(401, "Invalid token")
        try:
            claims = jwt.decode(token, settings.dev_jwt_secret,
                                algorithms=["HS256"],
                                options={"verify_aud": False})
        except jwt.PyJWTError:
            raise HTTPException(401, "Invalid or expired token")
        return _identity_from_claims(claims, settings.oidc_client_id)

    # OIDC mode: asymmetric algorithms only, checked before JWKS fetch.
    if alg not in {"RS256", "ES256"}:
        raise HTTPException(401, "Invalid token")
    try:
        signing_key = jwt.PyJWKClient(settings.oidc_jwks_url).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token, signing_key.key, algorithms=["RS256", "ES256"],
            audience=settings.oidc_audience, issuer=settings.oidc_issuer)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(401, "Invalid or expired token")
    return _identity_from_claims(claims, settings.oidc_client_id)


def get_identity(request: Request) -> Identity:
    """FastAPI dependency: authenticated identity or 401."""
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Missing bearer token")
    return verify_token(auth[7:].strip(), request.app.state.settings)


def mint_dev_token(settings, username: str, roles: list[str], ttl_seconds: int = 3600) -> str:
    """Mint a dev token. Refuses outside dev mode (used by the CLI script)."""
    import time
    if settings.auth_mode != "dev":
        raise RuntimeError("Refusing to mint: AUTH_MODE is not 'dev'.")
    settings.validate()
    now = int(time.time())
    return jwt.encode(
        {"sub": f"dev-{username}", "preferred_username": username,
         "roles": roles, "iat": now, "exp": now + ttl_seconds},
        settings.dev_jwt_secret, algorithm="HS256")
