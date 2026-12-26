"""Tests for sliding-window per-user and per-IP rate limiting middleware."""

from __future__ import annotations

import asyncio

import httpx
from fastapi import FastAPI

from app.auth.jwt_handler import create_access_token
from app.config import Settings
from app.middleware.rate_limiter import InMemorySlidingWindowStore


async def test_per_ip_rate_limit_enforced_with_headers(
    client: httpx.AsyncClient, test_settings: Settings
) -> None:
    limit = test_settings.RATE_LIMIT_IP_REQUESTS  # 5
    ip_header = {"X-Forwarded-For": "203.0.113.10"}

    for idx in range(limit):
        resp = await client.get("/", headers=ip_header)
        assert resp.status_code == 200
        assert resp.headers["x-ratelimit-limit"] == str(limit)
        assert int(resp.headers["x-ratelimit-remaining"]) == limit - idx - 1
        assert "x-ratelimit-reset" in resp.headers
        assert "x-ratelimit-policy" in resp.headers

    blocked = await client.get("/", headers=ip_header)
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1
    assert blocked.headers["x-ratelimit-remaining"] == "0"
    assert blocked.json()["error"] == "too_many_requests"


async def test_per_user_quota_isolation(
    client: httpx.AsyncClient, test_settings: Settings, user_headers: dict
) -> None:
    limit = test_settings.RATE_LIMIT_REQUESTS  # 10

    # Exhaust user 1's quota
    for _ in range(limit):
        resp = await client.get("/api/v1/users/users", headers=user_headers)
        assert resp.status_code == 200

    blocked = await client.get("/api/v1/users/users", headers=user_headers)
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1

    # User 2 must have a completely independent quota
    user2_token, _, _ = create_access_token(
        "user-2-id", "user2@example.com", "user", test_settings
    )
    user2_resp = await client.get(
        "/api/v1/users/users", headers={"Authorization": f"Bearer {user2_token}"}
    )
    assert user2_resp.status_code == 200
    assert int(user2_resp.headers["x-ratelimit-remaining"]) == limit - 1


async def test_admin_gets_higher_rate_limit_multiplier(
    client: httpx.AsyncClient, test_settings: Settings, admin_headers: dict
) -> None:
    expected_limit = (
        test_settings.RATE_LIMIT_REQUESTS * test_settings.RATE_LIMIT_ADMIN_MULTIPLIER
    )
    resp = await client.get("/api/v1/users/users", headers=admin_headers)
    assert resp.status_code == 200
    assert int(resp.headers["x-ratelimit-limit"]) == expected_limit


async def test_health_endpoint_is_exempt_from_rate_limit(
    client: httpx.AsyncClient,
) -> None:
    for _ in range(15):
        resp = await client.get("/health")
        assert resp.status_code == 200
        assert "x-ratelimit-limit" not in resp.headers


async def test_sliding_window_resets_after_expiry() -> None:
    store = InMemorySlidingWindowStore()
    r1 = await store.check_and_increment("user:abc", limit=2, window_seconds=0.15)
    r2 = await store.check_and_increment("user:abc", limit=2, window_seconds=0.15)
    r3 = await store.check_and_increment("user:abc", limit=2, window_seconds=0.15)
    assert r1.allowed and r2.allowed
    assert not r3.allowed
    assert r3.retry_after >= 1

    await asyncio.sleep(0.2)
    r4 = await store.check_and_increment("user:abc", limit=2, window_seconds=0.15)
    assert r4.allowed
    assert r4.remaining == 1


async def test_admin_can_inspect_and_reset_rate_limit_bucket(
    client: httpx.AsyncClient,
    test_settings: Settings,
    regular_user: dict,
    user_headers: dict,
    admin_headers: dict,
) -> None:
    # Exhaust user quota
    for _ in range(test_settings.RATE_LIMIT_REQUESTS):
        await client.get("/", headers=user_headers)
    assert (await client.get("/", headers=user_headers)).status_code == 429

    # Admin sees bucket with violation recorded
    summary = await client.get("/admin/rate-limits", headers=admin_headers)
    assert summary.status_code == 200
    body = summary.json()
    key = f"user:{regular_user['id']}"
    assert body["total_violations_429"] >= 1
    assert any(b["key"] == key and b["violations_429"] >= 1 for b in body["buckets"])

    # Admin resets the bucket and user can call again
    reset_resp = await client.delete(f"/admin/rate-limits/{key}", headers=admin_headers)
    assert reset_resp.status_code == 200
    assert (await client.get("/", headers=user_headers)).status_code == 200

    # Resetting a non-existent bucket returns 404
    missing = await client.delete(
        "/admin/rate-limits/user:does-not-exist", headers=admin_headers
    )
    assert missing.status_code == 404


async def test_rate_limit_store_pruning_and_reset_all() -> None:
    store = InMemorySlidingWindowStore(max_keys=1)
    await store.check_and_increment("ip:1.1.1.1", limit=5, window_seconds=0.05)
    await store.check_and_increment("ip:2.2.2.2", limit=5, window_seconds=0.05)
    await asyncio.sleep(0.08)
    # Trigger stale key pruning path
    await store.check_and_increment("ip:3.3.3.3", limit=5, window_seconds=10)
    usage = await store.get_all_usage()
    assert len(usage) == 1
    assert usage[0]["key"] == "ip:3.3.3.3"

    await store.reset_all()
    assert await store.get_all_usage() == []

