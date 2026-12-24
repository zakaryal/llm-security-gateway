"""Phase 2/6: authentication failures and the RBAC matrix."""
import jwt
import pytest

from app.config import Settings
from app.main import create_app
from tests.conftest import TEST_SECRET, auth_header


def test_health_is_public_and_reports_modes(client):
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["auth_mode"] == "dev"
    assert body["provider"] == "mock"


def test_no_token_rejected(client):
    assert client.post("/api/chat", json={"message": "hello"}).status_code == 401
    assert client.get("/api/audit").status_code == 401
    assert client.get("/api/policies").status_code == 401


def test_garbage_token_rejected(client):
    headers = {"Authorization": "Bearer not-a-token"}
    assert client.post("/api/chat", json={"message": "hi"}, headers=headers).status_code == 401


def test_wrong_secret_token_rejected(client):
    token = jwt.encode({"sub": "x", "roles": ["admin"]},
                       "a-completely-different-secret-that-is-long-enough",
                       algorithm="HS256")
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/policies", headers=headers).status_code == 401


def test_expired_token_rejected(client, settings):
    from app.security.authentication import mint_dev_token
    token = mint_dev_token(settings, "alice", ["user"], ttl_seconds=-10)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/chat", json={"message": "hi"}, headers=headers).status_code == 401


def test_rbac_matrix(client, user_headers, analyst_headers, admin_headers):
    # user: chat only
    assert client.post("/api/chat", json={"message": "hello"}, headers=user_headers).status_code == 200
    assert client.get("/api/audit", headers=user_headers).status_code == 403
    assert client.get("/api/policies", headers=user_headers).status_code == 403
    assert client.put("/api/policies/default", json={"review_threshold": 25},
                      headers=user_headers).status_code == 403
    # analyst: chat + audit + view policies, cannot edit policies
    assert client.post("/api/chat", json={"message": "hello"}, headers=analyst_headers).status_code == 200
    assert client.get("/api/audit", headers=analyst_headers).status_code == 200
    assert client.get("/api/policies", headers=analyst_headers).status_code == 200
    assert client.put("/api/policies/default", json={"review_threshold": 25},
                      headers=analyst_headers).status_code == 403
    # admin: everything
    assert client.get("/api/audit", headers=admin_headers).status_code == 200
    assert client.put("/api/policies/default", json={"review_threshold": 25},
                      headers=admin_headers).status_code == 200


def test_unknown_role_grants_nothing(client, settings):
    headers = auth_header(settings, "mallory", ("superuser",))
    assert client.post("/api/chat", json={"message": "hi"}, headers=headers).status_code == 403


def test_default_oidc_mode_fails_closed_without_config(tmp_path):
    settings = Settings(database_url=f"sqlite:///{tmp_path}/x.db",
                        presidio_enabled=False)
    assert settings.auth_mode == "oidc"
    with pytest.raises(RuntimeError, match="OIDC_ISSUER"):
        create_app(settings)


def test_dev_mode_requires_strong_operator_secret(tmp_path):
    for secret in ("", "short", "change-me"):
        settings = Settings(auth_mode="dev", dev_jwt_secret=secret,
                            database_url=f"sqlite:///{tmp_path}/x.db",
                            presidio_enabled=False)
        with pytest.raises(RuntimeError, match="DEV_JWT_SECRET"):
            create_app(settings)
    assert len(TEST_SECRET) >= 32
