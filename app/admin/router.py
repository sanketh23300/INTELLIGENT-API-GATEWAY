"""Admin monitoring endpoints: audit logs, aggregated metrics, and rate limits."""

from __future__ import annotations

import math
import time
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pymongo import DESCENDING

from app.auth.dependencies import AuthenticatedUser, require_admin
from app.config import Settings
from app.database import DatabaseManager, get_db
from app.gateway.circuit_breaker import CircuitBreakerRegistry
from app.middleware.rate_limiter import RateLimitStore
from app.middleware.request_logger import AsyncLogWriter

router = APIRouter(
    prefix="/admin",
    tags=["Admin Monitoring"],
    dependencies=[Depends(require_admin)],
)


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    sorted_vals = sorted(values)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    low = math.floor(idx)
    high = math.ceil(idx)
    if low == high:
        return round(sorted_vals[low], 3)
    weight = idx - low
    return round(sorted_vals[low] * (1 - weight) + sorted_vals[high] * weight, 3)


def _serialize_log(doc: Dict[str, Any]) -> Dict[str, Any]:
    serialized = dict(doc)
    serialized["id"] = str(serialized.pop("_id", ""))
    ts = serialized.get("timestamp")
    if isinstance(ts, datetime):
        serialized["timestamp"] = ts.isoformat()
    return serialized


@router.get("/logs", summary="Query paginated MongoDB request audit logs")
async def get_audit_logs(
    request: Request,
    service: Optional[str] = Query(default=None),
    method: Optional[str] = Query(default=None),
    status_code: Optional[int] = Query(default=None, ge=100, le=599),
    min_status: Optional[int] = Query(default=None, ge=100, le=599),
    user_id: Optional[str] = Query(default=None),
    rate_limited: Optional[bool] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db=Depends(get_db),
    _: AuthenticatedUser = Depends(require_admin),
) -> Dict[str, Any]:
    """Return structured gateway audit logs with flexible filtering."""
    log_writer: AsyncLogWriter = request.app.state.log_writer
    await log_writer.flush()

    query: Dict[str, Any] = {}
    if service:
        query["service"] = service
    if method:
        query["method"] = method.upper()
    if status_code is not None:
        query["status_code"] = status_code
    elif min_status is not None:
        query["status_code"] = {"$gte": min_status}
    if user_id:
        query["user_id"] = user_id
    if rate_limited is not None:
        query["rate_limited"] = rate_limited

    collection = db["request_logs"]
    total = await collection.count_documents(query)
    cursor = (
        collection.find(query)
        .sort("timestamp", DESCENDING)
        .skip(offset)
        .limit(limit)
    )
    docs = await cursor.to_list(length=limit)

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_serialize_log(d) for d in docs],
    }


@router.get("/metrics", summary="Get aggregated gateway performance and health metrics")
async def get_metrics(
    request: Request,
    sample_size: int = Query(default=5000, ge=100, le=20000),
    db=Depends(get_db),
    _: AuthenticatedUser = Depends(require_admin),
) -> Dict[str, Any]:
    """Aggregate traffic counts, error rates, latency percentiles, and breakers."""
    log_writer: AsyncLogWriter = request.app.state.log_writer
    await log_writer.flush()

    db_manager: DatabaseManager = request.app.state.db_manager
    breakers: CircuitBreakerRegistry = request.app.state.circuit_breakers
    started_at: float = request.app.state.started_at

    collection = db["request_logs"]
    total_all = await collection.count_documents({})
    docs = (
        await collection.find(
            {},
            {
                "status_code": 1,
                "latency_ms": 1,
                "gateway_overhead_ms": 1,
                "service": 1,
                "rate_limited": 1,
            },
        )
        .sort("timestamp", DESCENDING)
        .limit(sample_size)
        .to_list(length=sample_size)
    )

    latencies: List[float] = []
    overheads: List[float] = []
    by_service: Counter[str] = Counter()
    by_status: Counter[str] = Counter()
    success_2xx = 0
    redirect_3xx = 0
    client_4xx = 0
    server_5xx = 0
    rate_limited_count = 0

    for doc in docs:
        code = int(doc.get("status_code", 0))
        by_status[str(code)] += 1
        if 200 <= code < 300:
            success_2xx += 1
        elif 300 <= code < 400:
            redirect_3xx += 1
        elif 400 <= code < 500:
            client_4xx += 1
        elif code >= 500:
            server_5xx += 1

        if doc.get("rate_limited"):
            rate_limited_count += 1

        service = doc.get("service")
        if service:
            by_service[str(service)] += 1

        lat = doc.get("latency_ms")
        if isinstance(lat, (int, float)):
            latencies.append(float(lat))

        ovh = doc.get("gateway_overhead_ms")
        if isinstance(ovh, (int, float)):
            overheads.append(float(ovh))

    sampled = len(docs)
    error_count = client_4xx + server_5xx
    error_rate_pct = round((error_count / sampled) * 100, 2) if sampled else 0.0
    avg_latency = round(sum(latencies) / len(latencies), 3) if latencies else 0.0
    avg_overhead = round(sum(overheads) / len(overheads), 3) if overheads else 0.0

    return {
        "uptime_seconds": round(time.time() - started_at, 2),
        "database": {
            "backend": "mongomock" if db_manager.is_mock else "mongodb",
            "healthy": await db_manager.ping(),
        },
        "traffic": {
            "total_requests": total_all,
            "sampled_requests": sampled,
            "success_2xx": success_2xx,
            "redirect_3xx": redirect_3xx,
            "client_error_4xx": client_4xx,
            "server_error_5xx": server_5xx,
            "rate_limited_429": rate_limited_count,
            "error_rate_pct": error_rate_pct,
        },
        "latency_ms": {
            "avg": avg_latency,
            "p50": _percentile(latencies, 50),
            "p95": _percentile(latencies, 95),
            "p99": _percentile(latencies, 99),
            "max": round(max(latencies), 3) if latencies else 0.0,
        },
        "gateway_overhead_ms": {
            "avg": avg_overhead,
            "p50": _percentile(overheads, 50),
            "p95": _percentile(overheads, 95),
            "p99": _percentile(overheads, 99),
        },
        "requests_by_service": dict(by_service),
        "status_codes": dict(by_status),
        "circuit_breakers": breakers.get_all_snapshots(),
        "log_writer": {
            "written_count": log_writer.written_count,
            "dropped_count": log_writer.dropped_count,
        },
    }


@router.get("/rate-limits", summary="Inspect active per-user and per-IP rate limits")
async def get_rate_limits(
    request: Request,
    _: AuthenticatedUser = Depends(require_admin),
) -> Dict[str, Any]:
    """Return live sliding-window quota utilization and 429 violation counts."""
    settings: Settings = request.app.state.settings
    store: RateLimitStore = request.app.state.rate_limiter
    buckets = await store.get_all_usage()
    total_violations = sum(b["violations_429"] for b in buckets)

    return {
        "policy": {
            "user_limit": settings.RATE_LIMIT_REQUESTS,
            "ip_limit": settings.RATE_LIMIT_IP_REQUESTS,
            "admin_multiplier": settings.RATE_LIMIT_ADMIN_MULTIPLIER,
            "window_seconds": settings.RATE_LIMIT_WINDOW_SECONDS,
        },
        "active_buckets": len(buckets),
        "total_violations_429": total_violations,
        "buckets": buckets,
    }


@router.delete(
    "/rate-limits/{key:path}",
    summary="Reset a specific rate-limit bucket by key",
)
async def reset_rate_limit_bucket(
    key: str,
    request: Request,
    _: AuthenticatedUser = Depends(require_admin),
) -> Dict[str, Any]:
    """Clear quota usage and violations for a single key (e.g. user:<id>)."""
    store: RateLimitStore = request.app.state.rate_limiter
    existed = await store.reset_key(key)
    if not existed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Rate-limit bucket '{key}' not found.",
        )
    return {"message": f"Rate-limit bucket '{key}' has been reset.", "key": key}
