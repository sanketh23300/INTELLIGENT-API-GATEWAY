"""Tests for JWT authentication, token lifecycle, revocation, and RBAC."""

from __future__ import annotations

import time
import uuid

import httpx
import jwt
import pytest
from fastapi import FastAPI

from app.config import Settings


async def test_register_user_success(client: httpx.AsyncClient) -> None:
    resp = await client.post(
        "/auth/register",
        json={
            "email": "NewUser@Example.com",
            "password": "StrongPassword123!",
            "full_name": "New User",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["email"] == "newuser@example.com"
    assert data["role"] == "user"
    assert data["is_active"] is True
    assert "password_hash" not in data


async def test_register_duplicate_email_returns_409(
    client: httpx.AsyncClient, regular_user: dict
) -> None:
    resp = await client.post(
        "/auth/register",
        json={"email": regular_user["email"], "password": "AnotherPassword123!"},
    )
    assert resp.status_code == 409


async def test_register_short_password_returns_422(client: httpx.AsyncClient) -> None:
    resp = await client.post(
        "/auth/register",
        json={"email": "short@example.com", "password": "123"},
    )
    assert resp.status_code == 422


async def test_login_success_returns_token_pair(
    client: httpx.AsyncClient, regular_user: dict
) -> None:
    resp = await client.post(
        "/auth/login",
        json={"email": regular_user["email"], "password": regular_user["password"]},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["token_type"] == "bearer"
    assert data["access_token"]
    assert data["refresh_token"]
    assert data["expires_in"] > 0
    assert data["user"]["email"] == regular_user["email"]


async def test_login_invalid_password_returns_401(
    client: httpx.AsyncClient, regular_user: dict
) -> None:
    resp = await client.post(
        "/auth/login",
        json={"email": regular_user["email"], "password": "WrongPassword!"},
    )
    assert resp.status_code == 401
    assert "WWW-Authenticate" in resp.headers


async def test_login_unknown_email_returns_401(client: httpx.AsyncClient) -> None:
    resp = await client.post(
        "/auth/login",
        json={"email": "nobody@example.com", "password": "Password123!"},
    )
    assert resp.status_code == 401


async def test_me_endpoint_requires_auth(client: httpx.AsyncClient) -> None:
    resp = await client.get("/auth/me")
    assert resp.status_code == 401


async def test_me_endpoint_returns_profile(
    client: httpx.AsyncClient, regular_user: dict, user_headers: dict
) -> None:
    resp = await client.get("/auth/me", headers=user_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == regular_user["id"]
    assert data["email"] == regular_user["email"]


async def test_invalid_token_returns_401(client: httpx.AsyncClient) -> None:
    resp = await client.get(
        "/auth/me", headers={"Authorization": "Bearer not.a.valid.jwt"}
    )
    assert resp.status_code == 401


async def test_expired_token_returns_401(
    client: httpx.AsyncClient, test_settings: Settings, regular_user: dict
) -> None:
    now = int(time.time())
    expired_token = jwt.encode(
        {
            "sub": regular_user["id"],
            "email": regular_user["email"],
            "role": "user",
            "type": "access",
            "jti": str(uuid.uuid4()),
            "iat": now - 3600,
            "exp": now - 60,
        },
        test_settings.JWT_SECRET_KEY,
        algorithm=test_settings.JWT_ALGORITHM,
    )
    resp = await client.get(
        "/auth/me", headers={"Authorization": f"Bearer {expired_token}"}
    )
    assert resp.status_code == 401
    assert "expired" in resp.json()["detail"].lower()


async def test_refresh_token_cannot_be_used_as_access_token(
    client: httpx.AsyncClient, user_refresh_token: str
) -> None:
    resp = await client.get(
        "/auth/me", headers={"Authorization": f"Bearer {user_refresh_token}"}
    )
    assert resp.status_code == 401


async def test_refresh_rotates_token_and_revokes_old_one(
    client: httpx.AsyncClient, user_refresh_token: str
) -> None:
    first = await client.post(
        "/auth/refresh", json={"refresh_token": user_refresh_token}
    )
    assert first.status_code == 200
    new_tokens = first.json()
    assert new_tokens["access_token"]
    assert new_tokens["refresh_token"] != user_refresh_token

    # Reusing the old refresh token must fail after rotation
    reused = await client.post(
        "/auth/refresh", json={"refresh_token": user_refresh_token}
    )
    assert reused.status_code == 401
    assert "revoked" in reused.json()["detail"].lower()


async def test_logout_revokes_access_and_refresh_tokens(
    client: httpx.AsyncClient,
    user_headers: dict,
    user_refresh_token: str,
) -> None:
    logout_resp = await client.post(
        "/auth/logout",
        headers=user_headers,
        json={"refresh_token": user_refresh_token},
    )
    assert logout_resp.status_code == 200

    # Access token is now revoked
    me_resp = await client.get("/auth/me", headers=user_headers)
    assert me_resp.status_code == 401

    # Refresh token is also revoked
    refresh_resp = await client.post(
        "/auth/refresh", json={"refresh_token": user_refresh_token}
    )
    assert refresh_resp.status_code == 401


@pytest.mark.parametrize(
    "admin_path",
    ["/admin/logs", "/admin/metrics", "/admin/rate-limits"],
)
async def test_rbac_forbids_standard_user_on_admin_routes(
    client: httpx.AsyncClient, user_headers: dict, admin_path: str
) -> None:
    resp = await client.get(admin_path, headers=user_headers)
    assert resp.status_code == 403


async def test_rbac_allows_admin_on_admin_routes(
    client: httpx.AsyncClient, admin_headers: dict
) -> None:
    for path in ("/admin/logs", "/admin/metrics", "/admin/rate-limits"):
        resp = await client.get(path, headers=admin_headers)
        assert resp.status_code == 200


async def test_deactivated_user_cannot_login(
    client: httpx.AsyncClient, gateway_app: FastAPI, regular_user: dict
) -> None:
    db = gateway_app.state.db_manager.db
    await db["users"].update_one(
        {"_id": regular_user["id"]}, {"$set": {"is_active": False}}
    )
    resp = await client.post(
        "/auth/login",
        json={"email": regular_user["email"], "password": regular_user["password"]},
    )
    assert resp.status_code == 403


async def test_jwt_helpers_and_revocation_cache_edge_cases(
    gateway_app: FastAPI,
) -> None:
    from datetime import datetime, timedelta, timezone

    from app.auth.jwt_handler import (
        RevocationCache,
        is_token_revoked,
        revoke_token,
        verify_password,
    )

    # Corrupt hash handled safely
    assert verify_password("secret", "not-a-valid-bcrypt-hash") is False

    # RevocationCache add, hit, prune expired, clear
    cache = RevocationCache()
    past = datetime.now(timezone.utc) - timedelta(seconds=10)
    future = datetime.now(timezone.utc) + timedelta(minutes=5)
    cache.add("expired-jti", past)
    cache.add("active-jti", future)
    assert cache.contains("expired-jti") is False
    assert cache.contains("active-jti") is True
    cache.add("expired-2", past)
    cache.prune()
    assert cache.contains("expired-2") is False
    cache.clear()
    assert cache.contains("active-jti") is False

    # DB fallback when cache is empty + duplicate revoke idempotency
    db = gateway_app.state.db_manager.db
    await revoke_token(db, "db-only-jti", future, "u-1", "test", cache=None)
    await revoke_token(db, "db-only-jti", future, "u-1", "test", cache=None)
    assert await is_token_revoked(db, "db-only-jti", cache=cache) is True
    assert cache.contains("db-only-jti") is True
    assert await is_token_revoked(None, "anything", cache=None) is False

