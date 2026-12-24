"""Shared fixtures: dev-mode app on a temporary SQLite database.

Dev mode is explicit here (AUTH_MODE=dev equivalent via Settings) with
a clearly fake test-only secret. Presidio is disabled in tests so the
suite is hermetic; the fallback recognizers are what gets exercised.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.security.authentication import mint_dev_token

TEST_SECRET = "test-only-dev-secret-not-for-production-0123456789"


@pytest.fixture()
def settings(tmp_path):
    return Settings(
        auth_mode="dev",
        dev_jwt_secret=TEST_SECRET,
        database_url=f"sqlite:///{tmp_path}/test.db",
        provider="mock",
        presidio_enabled=False,
    )


@pytest.fixture()
def client(settings):
    return TestClient(create_app(settings))


def auth_header(settings, username="alice", roles=("user",)):
    token = mint_dev_token(settings, username, list(roles))
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def user_headers(settings):
    return auth_header(settings, "alice", ("user",))


@pytest.fixture()
def analyst_headers(settings):
    return auth_header(settings, "bob", ("analyst",))


@pytest.fixture()
def admin_headers(settings):
    return auth_header(settings, "carol", ("admin",))
