"""Dynamic async reverse-proxy routing for /api/v1/{service}/{path:path}."""

from __future__ import annotations

import time
from typing import Dict

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from app.auth.dependencies import AuthenticatedUser, get_current_user
from app.config import Settings
from app.gateway.circuit_breaker import CircuitBreakerRegistry

router = APIRouter(prefix="/api/v1", tags=["Gateway Proxy"])

# RFC 7230 hop-by-hop headers that must not be forwarded across proxies
HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)

PROXY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


def _is_safe_path(path: str) -> bool:
    """Reject path traversal segments and absolute-URL smuggling attempts."""
    if "://" in path or path.startswith("//"):
        return False
    segments = path.split("/")
    return all(seg not in ("..",) for seg in segments)


def _build_upstream_headers(
    request: Request,
    service: str,
    current_user: AuthenticatedUser,
) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for key, value in request.headers.items():
        if key.lower() not in HOP_BY_HOP_HEADERS:
            headers[key] = value

    client_ip = getattr(request.state, "client_ip", None) or (
        request.client.host if request.client else "unknown"
    )
    existing_xff = headers.get("x-forwarded-for") or headers.get("X-Forwarded-For")
    headers["X-Forwarded-For"] = (
        f"{existing_xff}, {client_ip}" if existing_xff else client_ip
    )
    headers["X-Forwarded-Proto"] = request.url.scheme
    headers["X-Forwarded-Host"] = request.headers.get("host", "")

    request_id = getattr(request.state, "request_id", "")
    if request_id:
        headers["X-Request-ID"] = request_id

    # Trusted identity headers injected by the gateway after JWT verification
    headers["X-Gateway-Service"] = service
    headers["X-Gateway-User-Id"] = current_user.id
    headers["X-Gateway-User-Email"] = current_user.email
    headers["X-Gateway-User-Role"] = current_user.role
    return headers


def _filter_response_headers(upstream_headers: httpx.Headers) -> Dict[str, str]:
    filtered: Dict[str, str] = {}
    for key, value in upstream_headers.items():
        if key.lower() not in HOP_BY_HOP_HEADERS and key.lower() != "content-encoding":
            filtered[key] = value
    return filtered


async def _forward_request(
    service: str,
    path: str,
    request: Request,
    current_user: AuthenticatedUser,
) -> Response:
    settings: Settings = request.app.state.settings
    upstream_base = settings.UPSTREAM_SERVICES.get(service)
    if not upstream_base:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown upstream service '{service}'.",
        )

    if not _is_safe_path(path):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid request path.",
        )

    registry: CircuitBreakerRegistry = request.app.state.circuit_breakers
    breaker = registry.get(service)
    allowed, retry_after = breaker.can_execute()
    if not allowed:
        retry_seconds = max(1, int(retry_after) + 1)
        request.state.proxy_error = f"circuit_open:{service}"
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": (
                    f"Upstream service '{service}' is temporarily unavailable "
                    f"(circuit breaker open)."
                ),
                "service": service,
                "retry_after": retry_seconds,
            },
            headers={"Retry-After": str(retry_seconds)},
        )

    clean_base = upstream_base.rstrip("/")
    clean_path = path.lstrip("/")
    target_url = f"{clean_base}/{clean_path}" if clean_path else clean_base

    headers = _build_upstream_headers(request, service, current_user)
    body = await request.body()
    http_client: httpx.AsyncClient = request.app.state.http_client

    upstream_start = time.perf_counter()
    try:
        upstream_response = await http_client.request(
            method=request.method,
            url=target_url,
            params=request.query_params.multi_items(),
            headers=headers,
            content=body if body else None,
            timeout=settings.UPSTREAM_TIMEOUT_SECONDS,
        )
    except httpx.TimeoutException as exc:
        upstream_ms = round((time.perf_counter() - upstream_start) * 1000, 3)
        request.state.upstream_latency_ms = upstream_ms
        request.state.proxy_error = f"upstream_timeout:{service}"
        breaker.record_failure(f"Timeout after {settings.UPSTREAM_TIMEOUT_SECONDS}s")
        return JSONResponse(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            content={
                "detail": f"Upstream service '{service}' timed out.",
                "service": service,
                "error": "gateway_timeout",
            },
        )
    except httpx.RequestError as exc:
        upstream_ms = round((time.perf_counter() - upstream_start) * 1000, 3)
        request.state.upstream_latency_ms = upstream_ms
        request.state.proxy_error = f"bad_gateway:{type(exc).__name__}"
        breaker.record_failure(str(exc))
        return JSONResponse(
            status_code=status.HTTP_502_BAD_GATEWAY,
            content={
                "detail": f"Failed to reach upstream service '{service}'.",
                "service": service,
                "error": "bad_gateway",
            },
        )

    upstream_ms = round((time.perf_counter() - upstream_start) * 1000, 3)
    request.state.upstream_latency_ms = upstream_ms

    if upstream_response.status_code >= 500:
        breaker.record_failure(f"HTTP {upstream_response.status_code}")
    else:
        breaker.record_success()

    req_start = getattr(request.state, "request_start_perf", upstream_start)
    total_so_far_ms = (time.perf_counter() - req_start) * 1000
    overhead_ms = round(max(0.0, total_so_far_ms - upstream_ms), 3)

    response_headers = _filter_response_headers(upstream_response.headers)
    response_headers["X-Upstream-Time-Ms"] = f"{upstream_ms:.3f}"
    response_headers["X-Gateway-Overhead-Ms"] = f"{overhead_ms:.3f}"
    response_headers["X-Gateway-Service"] = service

    return Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
        headers=response_headers,
    )


@router.api_route(
    "/{service}",
    methods=PROXY_METHODS,
    summary="Proxy request to an upstream service root path",
)
async def proxy_service_root(
    service: str,
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> Response:
    return await _forward_request(service, "", request, current_user)


@router.api_route(
    "/{service}/{path:path}",
    methods=PROXY_METHODS,
    summary="Proxy request dynamically to an upstream microservice path",
)
async def proxy_service_path(
    service: str,
    path: str,
    request: Request,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> Response:
    return await _forward_request(service, path, request, current_user)
