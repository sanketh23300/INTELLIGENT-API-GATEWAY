"""Tests for MongoDB audit logging, admin metrics, and system health endpoints."""

from __future__ import annotations

import httpx
from fastapi import FastAPI


async def test_root_and_health_endpoints(client: httpx.AsyncClient) -> None:
    root_resp = await client.get("/")
    assert root_resp.status_code == 200
    assert root_resp.json()["health"] == "/health"

    health_resp = await client.get("/health")
    assert health_resp.status_code == 200
    data = health_resp.json()
    assert data["status"] == "healthy"
    assert data["database"]["connected"] is True
    assert data["database"]["backend"] == "mongomock"
    assert "users" in data["upstream_services"]


async def test_audit_log_structure_in_mongodb(
    client: httpx.AsyncClient,
    gateway_app: FastAPI,
    regular_user: dict,
    user_headers: dict,
    admin_headers: dict,
) -> None:
    proxy_resp = await client.get(
        "/api/v1/users/users?active=true",
        headers={**user_headers, "User-Agent": "pytest-client/1.0"},
    )
    assert proxy_resp.status_code == 200
    req_id = proxy_resp.headers["x-request-id"]

    logs_resp = await client.get(
        "/admin/logs",
        headers=admin_headers,
        params={"service": "users", "method": "GET", "status_code": 200},
    )
    assert logs_resp.status_code == 200
    payload = logs_resp.json()
    assert payload["total"] >= 1
    entry = next(item for item in payload["items"] if item["request_id"] == req_id)

    expected_fields = {
        "id",
        "request_id",
        "timestamp",
        "method",
        "path",
        "query_params",
        "service",
        "status_code",
        "latency_ms",
        "upstream_latency_ms",
        "gateway_overhead_ms",
        "client_ip",
        "user_id",
        "user_email",
        "user_role",
        "user_agent",
        "response_size_bytes",
        "rate_limited",
    }
    assert expected_fields.issubset(entry.keys())
    assert entry["service"] == "users"
    assert entry["query_params"] == "active=true"
    assert entry["user_id"] == regular_user["id"]
    assert entry["user_email"] == regular_user["email"]
    assert entry["user_agent"] == "pytest-client/1.0"
    assert entry["rate_limited"] is False
    assert entry["latency_ms"] >= 0.0
    assert entry["gateway_overhead_ms"] >= 0.0


async def test_rate_limited_requests_are_logged(
    client: httpx.AsyncClient, admin_headers: dict
) -> None:
    ip_hdr = {"X-Forwarded-For": "192.0.2.99"}
    for _ in range(6):  # IP limit is 5
        await client.get("/", headers=ip_hdr)

    logs_resp = await client.get(
        "/admin/logs",
        headers=admin_headers,
        params={"rate_limited": True, "status_code": 429},
    )
    assert logs_resp.status_code == 200
    data = logs_resp.json()
    assert data["total"] >= 1
    assert data["items"][0]["status_code"] == 429
    assert data["items"][0]["rate_limited"] is True


async def test_admin_logs_pagination_and_filtering(
    client: httpx.AsyncClient, user_headers: dict, admin_headers: dict
) -> None:
    for _ in range(3):
        await client.get("/api/v1/users/users", headers=user_headers)
    await client.get("/api/v1/orders/orders", headers=user_headers)

    page1 = await client.get(
        "/admin/logs",
        headers=admin_headers,
        params={"service": "users", "limit": 2, "offset": 0},
    )
    assert page1.status_code == 200
    d1 = page1.json()
    assert d1["total"] == 3
    assert len(d1["items"]) == 2

    page2 = await client.get(
        "/admin/logs",
        headers=admin_headers,
        params={"service": "users", "limit": 2, "offset": 2},
    )
    assert page2.status_code == 200
    assert len(page2.json()["items"]) == 1


async def test_admin_metrics_aggregates_traffic_and_percentiles(
    client: httpx.AsyncClient, user_headers: dict, admin_headers: dict
) -> None:
    await client.get("/api/v1/users/users", headers=user_headers)
    await client.get("/api/v1/orders/orders", headers=user_headers)
    await client.get("/api/v1/users/users/missing", headers=user_headers)

    resp = await client.get("/admin/metrics", headers=admin_headers)
    assert resp.status_code == 200
    metrics = resp.json()

    assert metrics["database"]["healthy"] is True
    assert metrics["traffic"]["total_requests"] >= 3
    assert metrics["traffic"]["success_2xx"] >= 2
    assert metrics["traffic"]["client_error_4xx"] >= 1
    assert metrics["requests_by_service"]["users"] == 2
    assert metrics["requests_by_service"]["orders"] == 1
    assert metrics["latency_ms"]["p95"] >= metrics["latency_ms"]["p50"]
    assert "users" in metrics["circuit_breakers"]
    assert "orders" in metrics["circuit_breakers"]
    assert metrics["log_writer"]["dropped_count"] == 0


async def test_database_fallback_and_admin_seed() -> None:
    from app.config import Settings
    from app.database import DatabaseManager
    from app.main import create_app

    # Unreachable MongoDB triggers graceful fallback to mongomock-motor
    fallback_settings = Settings(
        MONGODB_URL="mongodb://127.0.0.1:1",
        MONGODB_TIMEOUT_MS=100,
        USE_MOCK_DB=False,
        ALLOW_MOCK_FALLBACK=True,
        DEFAULT_ADMIN_EMAIL="seeded-admin@example.com",
        DEFAULT_ADMIN_PASSWORD="SeededPassword123!",
    )
    app = create_app(settings_override=fallback_settings)
    async with app.router.lifespan_context(app):
        assert app.state.db_manager.is_mock is True
        db = app.state.db_manager.db
        seeded = await db["users"].find_one({"email": "seeded-admin@example.com"})
        assert seeded is not None
        assert seeded["role"] == "admin"

    # When fallback is disabled, connection error propagates
    strict_settings = Settings(
        MONGODB_URL="mongodb://127.0.0.1:1",
        MONGODB_TIMEOUT_MS=100,
        USE_MOCK_DB=False,
        ALLOW_MOCK_FALLBACK=False,
    )
    strict_manager = DatabaseManager(strict_settings)
    try:
        await strict_manager.connect()
        raise AssertionError("Expected MongoDB connection error")
    except Exception:
        pass
    assert await strict_manager.ping() is False


async def test_async_log_writer_queue_full_drops_gracefully() -> None:
    from app.middleware.request_logger import AsyncLogWriter

    writer = AsyncLogWriter(max_queue_size=1, batch_size=10, flush_interval=0.05)
    writer.enqueue({"id": 1})
    writer.enqueue({"id": 2})
    assert writer.dropped_count == 1
    await writer.flush()
    assert writer.dropped_count == 1


async def test_admin_logs_min_status_filter_and_empty_metrics(
    client: httpx.AsyncClient, admin_headers: dict
) -> None:
    from app.admin.router import _percentile

    assert _percentile([], 95) == 0.0
    assert _percentile([10.0], 95) == 10.0

    # Seed a 503 response log via upstream error
    await client.get("/api/v1/orders/error?status=503", headers=admin_headers)
    resp = await client.get(
        "/admin/logs", headers=admin_headers, params={"min_status": 400}
    )
    assert resp.status_code == 200
    assert resp.json()["total"] >= 1

