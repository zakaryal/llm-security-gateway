import hmac
import jwt
from jwt import PyJWKClient
from fastapi import Depends, Header, HTTPException, Request
from . import config

_jwks = PyJWKClient(config.KEYCLOAK_JWKS_URL)

def check_service_key(provided: str | None, configured: str | None = None) -> bool:
    """Constant-time service-key check. Empty configured key = disabled."""
    configured = config.SERVICE_API_KEY if configured is None else configured
    if not configured or not provided:
        return False
    return hmac.compare_digest(provided, configured)

def current_user(request: Request, authorization: str | None = Header(default=None)):
    # Internal apps: X-API-Key (role user only, never admin). Wrong key = 401,
    # it does not fall through to other auth.
    api_key = request.headers.get("x-api-key")
    if api_key is not None:
        if check_service_key(api_key):
            return {"sub": "service", "roles": ["user"]}
        raise HTTPException(401, "Invalid API key")
    if config.DEV_MODE and request.headers.get("x-dev-role") in ("user", "admin"):
        return {"sub": "dev", "roles": [request.headers["x-dev-role"]]}
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    try:
        key = _jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})
    except Exception as e:
        raise HTTPException(401, f"Invalid token: {e}")
    if claims.get("iss") not in config.ALLOWED_ISSUERS:
        raise HTTPException(401, "Invalid issuer")
    roles = claims.get("realm_access", {}).get("roles", [])
    return {"sub": claims.get("sub"), "roles": roles}

def require_role(role: str):
    def dep(user=Depends(current_user)):
        # Backend enforcement: admin inherits user; user never inherits admin.
        if role == "user" and not ({"user", "admin"} & set(user["roles"])):
            raise HTTPException(403, "Requires user role")
        if role == "admin" and "admin" not in user["roles"]:
            raise HTTPException(403, "Requires admin role")
        return user
    return dep

def primary_role(user) -> str:
    return "admin" if "admin" in user["roles"] else "user"
