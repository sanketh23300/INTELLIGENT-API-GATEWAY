"""Shared pytest fixtures: async test client, mock MongoDB, and JWT helpers."""

from __future__ import annotations

import uuid
from typing import AsyncGenerator, Dict

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI

from app.auth.jwt_handler import create_access_token, create_refresh_token, hash_password
from app.config import Settings
from app.database import utcnow
from app.main import create_app
from mock_upstream.service import app as mock_upstream_app


@pytest.fixture
def test_settings() -> Settings:
    """Isolated settings backed by in-memory mock MongoDB."""
    return Settings(
        ENVIRONMENT="test",
        USE_MOCK_DB=True,
        ALLOW_MOCK_FALLBACK=True,
        JWT_SECRET_KEY="unit-test-secret-key-at-least-32-bytes-long",
        JWT_ALGORITHM="HS256",
        ACCESS_TOKEN_EXPIRE_MINUTES=15,
        REFRESH_TOKEN_EXPIRE_DAYS=2,
        RATE_LIMIT_REQUESTS=10,
        RATE_LIMIT_IP_REQUESTS=5,
        RATE_LIMIT_WINDOW_SECONDS=60,
        RATE_LIMIT_ADMIN_MULTIPLIER=3,
        UPSTREAM_SERVICES={
            "users": "http://mock-upstream",
            "orders": "http://mock-upstream",
            "mock": "http://mock-upstream",
        },
        UPSTREAM_TIMEOUT_SECONDS=2.0,
        CIRCUIT_BREAKER_FAILURE_THRESHOLD=3,
        CIRCUIT_BREAKER_RECOVERY_TIMEOUT=0.2,
        CIRCUIT_BREAKER_HALF_OPEN_MAX_CALLS=1,
        LOG_FLUSH_INTERVAL_SECONDS=0.05,
    )


@pytest_asyncio.fixture
async def gateway_app(test_settings: Settings) -> AsyncGenerator[FastAPI, None]:
    """Create a fresh gateway app with mocked DB and ASGITransport upstream."""
    upstream_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mock_upstream_app),
        base_url="http://mock-upstream",
    )
    app = create_app(
        settings_override=test_settings,
        http_client_override=upstream_client,
    )
    async with app.router.lifespan_context(app):
        yield app
    await upstream_client.aclose()


@pytest_asyncio.fixture
async def client(gateway_app: FastAPI) -> AsyncGenerator[httpx.AsyncClient, None]:
    """Async HTTP client talking directly to the gateway ASGI app."""
    transport = httpx.ASGITransport(app=gateway_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest_asyncio.fixture
async def regular_user(gateway_app: FastAPI) -> Dict[str, str]:
    """Insert a standard 'user' account into mock MongoDB and return credentials."""
    db = gateway_app.state.db_manager.db
    user_id = str(uuid.uuid4())
    email = "user@example.com"
    password = "UserPassword123!"
    await db["users"].insert_one(
        {
            "_id": user_id,
            "email": email,
            "full_name": "Regular User",
            "password_hash": hash_password(password),
            "role": "user",
            "is_active": True,
            "created_at": utcnow(),
        }
    )
    return {"id": user_id, "email": email, "password": password, "role": "user"}


@pytest_asyncio.fixture
async def admin_user(gateway_app: FastAPI) -> Dict[str, str]:
    """Insert an 'admin' account into mock MongoDB and return credentials."""
    db = gateway_app.state.db_manager.db
    user_id = str(uuid.uuid4())
    email = "admin@example.com"
    password = "AdminPassword123!"
    await db["users"].insert_one(
        {
            "_id": user_id,
            "email": email,
            "full_name": "Admin User",
            "password_hash": hash_password(password),
            "role": "admin",
            "is_active": True,
            "created_at": utcnow(),
        }
    )
    return {"id": user_id, "email": email, "password": password, "role": "admin"}


@pytest.fixture
def user_token(test_settings: Settings, regular_user: Dict[str, str]) -> str:
    token, _, _ = create_access_token(
        regular_user["id"], regular_user["email"], "user", test_settings
    )
    return token


@pytest.fixture
def user_refresh_token(test_settings: Settings, regular_user: Dict[str, str]) -> str:
    token, _, _ = create_refresh_token(
        regular_user["id"], regular_user["email"], "user", test_settings
    )
    return token


@pytest.fixture
def admin_token(test_settings: Settings, admin_user: Dict[str, str]) -> str:
    token, _, _ = create_access_token(
        admin_user["id"], admin_user["email"], "admin", test_settings
    )
    return token


@pytest.fixture
def user_headers(user_token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {user_token}"}


@pytest.fixture
def admin_headers(admin_token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {admin_token}"}
