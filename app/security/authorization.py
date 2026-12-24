"""Role-based authorization (RBAC), enforced on the backend.

Roles: user (send chat), analyst (inspect security events),
admin (manage policies). Admin inherits analyst and user access;
analyst inherits user access.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException

from app.security.authentication import Identity, get_identity

ROLE_HIERARCHY = {
    "user": {"user"},
    "analyst": {"analyst", "user"},
    "admin": {"admin", "analyst", "user"},
}


def effective_roles(identity: Identity) -> set[str]:
    granted: set[str] = set()
    for role in identity.roles:
        granted |= ROLE_HIERARCHY.get(role, set())
    return granted


def require_role(*allowed: str):
    """Dependency factory: 403 unless the identity holds an allowed role."""
    def dependency(identity: Identity = Depends(get_identity)) -> Identity:
        if not effective_roles(identity) & set(allowed):
            raise HTTPException(
                403, f"Requires role: {' or '.join(allowed)}")
        return identity
    return dependency
