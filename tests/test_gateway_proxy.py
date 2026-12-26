"""Tests for dynamic reverse-proxy forwarding, header injection, and circuit breakers."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import httpx
from fastapi import FastAPI


async def test_proxy_requires_authentication(client: httpx.AsyncClient) -> None:
    resp = await client.get("/api/v1/users/users")
    assert resp.status_code == 401


async def test_proxy_forwards_get_and_sets_timing_headers(
    client: httpx.AsyncClient, user_headers: dict
) -> None:
    resp = await client.get("/api/v1/users/users", headers=user_headers)
    assert resp.status_code == 200
    users = resp.json()
    assert isinstance(users, list)
    assert len(users) >= 2
    assert resp.headers["x-gateway-service"] == "users"
    assert "x-upstream-time-ms" in resp.headers
    assert "x-gateway-overhead-ms" in resp.headers
    assert "x-request-id" in resp.headers
    assert "x-response-time-ms" in resp.headers


async def test_proxy_forwards_post_put_delete(
    client: httpx.AsyncClient, user_headers: dict
) -> None:
    create_resp = await client.post(
        "/api/v1/users/users",
        headers=user_headers,
        json={"name": "Charlie", "email": "charlie@example.com"},
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["name"] == "Charlie"
    uid = created["id"]

    put_resp = await client.put(
        f"/api/v1/users/users/{uid}",
        headers=user_headers,
        json={"name": "Charlie Updated", "email": "charlie2@example.com"},
    )
    assert put_resp.status_code == 200
    assert put_resp.json()["name"] == "Charlie Updated"

    del_resp = await client.delete(f"/api/v1/users/users/{uid}", headers=user_headers)
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True


async def test_proxy_injects_trusted_headers_and_forwards_query(
    client: httpx.AsyncClient, regular_user: dict, user_headers: dict
) -> None:
    headers = {
        **user_headers,
        "X-Request-ID": "trace-abc-123",
        "X-Forwarded-For": "198.51.100.5",
    }
    resp = await client.post(
        "/api/v1/mock/echo?foo=bar&env=staging",
        headers=headers,
        json={"hello": "world"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["method"] == "POST"
    assert data["query_params"] == {"foo": "bar", "env": "staging"}
    echoed_headers = {k.lower(): v for k, v in data["headers"].items()}
    assert echoed_headers["x-gateway-user-id"] == regular_user["id"]
    assert echoed_headers["x-gateway-user-email"] == regular_user["email"]
    assert echoed_headers["x-gateway-user-role"] == "user"
    assert echoed_headers["x-gateway-service"] == "mock"
    assert echoed_headers["x-request-id"] == "trace-abc-123"
    assert "198.51.100.5" in echoed_headers["x-forwarded-for"]


async def test_proxy_unknown_service_returns_404(
    client: httpx.AsyncClient, user_headers: dict
) -> None:
    resp = await client.get("/api/v1/payments/charges", headers=user_headers)
    assert resp.status_code == 404
    assert "unknown upstream service" in resp.json()["detail"].lower()


async def test_proxy_rejects_path_traversal(
    client: httpx.AsyncClient, user_headers: dict
) -> None:
    resp = await client.get("/api/v1/users/../../etc/passwd", headers=user_headers)
    # Starlette may normalize or router rejects; ensure it never reaches upstream 200
    assert resp.status_code in (400, 404)

    encoded = await client.get("/api/v1/users/a/..%2Fb", headers=user_headers)
    assert encoded.status_code in (400, 404)


async def test_proxy_upstream_timeout_returns_504(
    client: httpx.AsyncClient, gateway_app: FastAPI, user_headers: dict
) -> None:
    original_client = gateway_app.state.http_client
    mock_client = AsyncMock()
    mock_client.request.side_effect = httpx.ReadTimeout("upstream timed out")
    gateway_app.state.http_client = mock_client
    try:
        resp = await client.get("/api/v1/orders/orders", headers=user_headers)
        assert resp.status_code == 504
        assert resp.json()["error"] == "gateway_timeout"
    finally:
        gateway_app.state.http_client = original_client


async def test_proxy_upstream_connect_error_returns_502(
    client: httpx.AsyncClient, gateway_app: FastAPI, user_headers: dict
) -> None:
    original_client = gateway_app.state.http_client
    mock_client = AsyncMock()
    mock_client.request.side_effect = httpx.ConnectError("connection refused")
    gateway_app.state.http_client = mock_client
    try:
        resp = await client.get("/api/v1/orders/orders", headers=user_headers)
        assert resp.status_code == 502
        assert resp.json()["error"] == "bad_gateway"
    finally:
        gateway_app.state.http_client = original_client


async def test_circuit_breaker_opens_and_recovers(
    client: httpx.AsyncClient, gateway_app: FastAPI, user_headers: dict
) -> None:
    # failure_threshold=3, recovery_timeout=0.2 in test_settings
    for _ in range(3):
        resp = await client.get("/api/v1/orders/error?status=503", headers=user_headers)
        assert resp.status_code == 503

    # Circuit is now OPEN -> fast-fail 503 with Retry-After header
    short_circuited = await client.get("/api/v1/orders/orders", headers=user_headers)
    assert short_circuited.status_code == 503
    assert "retry-after" in short_circuited.headers
    assert "circuit breaker open" in short_circuited.json()["detail"].lower()

    cb_snapshot = gateway_app.state.circuit_breakers.get("orders").snapshot()
    assert cb_snapshot["state"] == "open"
    assert cb_snapshot["total_short_circuited"] == 1

    # Wait for recovery_timeout -> HALF_OPEN probe succeeds -> CLOSED
    await asyncio.sleep(0.25)
    recovered = await client.get("/api/v1/orders/orders", headers=user_headers)
    assert recovered.status_code == 200
    assert gateway_app.state.circuit_breakers.get("orders").snapshot()["state"] == "closed"


async def test_upstream_4xx_does_not_trip_circuit_breaker(
    client: httpx.AsyncClient, gateway_app: FastAPI, user_headers: dict
) -> None:
    for _ in range(4):
        resp = await client.get("/api/v1/users/users/does-not-exist", headers=user_headers)
        assert resp.status_code == 404

    cb_snapshot = gateway_app.state.circuit_breakers.get("users").snapshot()
    assert cb_snapshot["state"] == "closed"
    assert cb_snapshot["consecutive_failures"] == 0


async def test_circuit_breaker_half_open_failure_and_registry_reset() -> None:
    from app.gateway.circuit_breaker import (
        CircuitBreakerRegistry,
        CircuitOpenError,
        CircuitState,
    )

    err = CircuitOpenError("billing", 4.2)
    assert err.retry_after == 5
    assert "billing" in str(err)

    registry = CircuitBreakerRegistry(
        failure_threshold=1,
        recovery_timeout=0.05,
        half_open_max_calls=1,
    )
    cb = registry.get("billing")
    cb.record_failure("boom")
    assert cb.state == CircuitState.OPEN

    await asyncio.sleep(0.08)
    allowed1, _ = cb.can_execute()
    allowed2, _ = cb.can_execute()
    assert allowed1 is True
    assert cb.state == CircuitState.HALF_OPEN
    assert allowed2 is False

    # Failure in HALF_OPEN immediately re-opens circuit
    cb.record_failure("still down")
    assert cb.state == CircuitState.OPEN

    registry.reset_all()
    assert registry.get("billing").state == CircuitState.CLOSED
    assert "billing" in registry.get_all_snapshots()


async def test_proxy_service_root_and_invalid_path() -> None:
    from app.gateway.router import _is_safe_path

    assert _is_safe_path("users/123") is True
    assert _is_safe_path("a/../b") is False
    assert _is_safe_path("http://evil.com/steal") is False
    assert _is_safe_path("//evil.com/steal") is False

