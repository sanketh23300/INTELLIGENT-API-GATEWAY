"""Intelligent API Gateway FastAPI application entrypoint."""

from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

import httpx
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.admin.router import router as admin_router
from app.auth.jwt_handler import RevocationCache, hash_password_async
from app.auth.router import router as auth_router
from app.config import Settings, get_settings
from app.database import DatabaseManager, utcnow
from app.gateway.circuit_breaker import CircuitBreakerRegistry
from app.gateway.router import router as gateway_router
from app.middleware.rate_limiter import InMemorySlidingWindowStore, RateLimitMiddleware
from app.middleware.request_logger import AsyncLogWriter, RequestLoggerMiddleware

logger = logging.getLogger(__name__)


async def _seed_default_admin(db: Any, settings: Settings) -> None:
    """Optionally bootstrap an admin account from environment variables."""
    email = settings.DEFAULT_ADMIN_EMAIL.strip().lower()
    password = settings.DEFAULT_ADMIN_PASSWORD
    if not email or not password:
        return

    existing = await db["users"].find_one({"email": email}, {"_id": 1})
    if existing is not None:
        return

    await db["users"].insert_one(
        {
            "_id": str(uuid.uuid4()),
            "email": email,
            "full_name": "Gateway Administrator",
            "password_hash": await hash_password_async(password),
            "role": "admin",
            "is_active": True,
            "created_at": utcnow(),
        }
    )
    logger.info("Seeded default admin account: %s", email)


def create_app(
    settings_override: Optional[Settings] = None,
    http_client_override: Optional[httpx.AsyncClient] = None,
) -> FastAPI:
    """Create and configure a FastAPI Intelligent API Gateway instance."""
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.started_at = time.time()
        db_manager = DatabaseManager(settings)
        db = await db_manager.connect()
        app.state.db_manager = db_manager

        await _seed_default_admin(db, settings)

        owns_http_client = http_client_override is None
        if http_client_override is not None:
            app.state.http_client = http_client_override
        else:
            limits = httpx.Limits(
                max_connections=settings.UPSTREAM_MAX_CONNECTIONS,
                max_keepalive_connections=settings.UPSTREAM_MAX_KEEPALIVE,
            )
            app.state.http_client = httpx.AsyncClient(
                limits=limits,
                timeout=settings.UPSTREAM_TIMEOUT_SECONDS,
                follow_redirects=False,
            )

        await app.state.log_writer.start(db)
        try:
            yield
        finally:
            await app.state.log_writer.stop()
            if owns_http_client:
                await app.state.http_client.aclose()
            await db_manager.close()

    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "Production-grade async API Gateway featuring JWT authentication, "
            "RBAC, sliding-window rate limiting, dynamic reverse-proxy routing, "
            "circuit breakers, and MongoDB audit logging."
        ),
        lifespan=lifespan,
    )

    # Shared runtime state
    app.state.settings = settings
    app.state.revocation_cache = RevocationCache()
    app.state.rate_limiter = InMemorySlidingWindowStore()
    app.state.circuit_breakers = CircuitBreakerRegistry(
        failure_threshold=settings.CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        recovery_timeout=settings.CIRCUIT_BREAKER_RECOVERY_TIMEOUT,
        half_open_max_calls=settings.CIRCUIT_BREAKER_HALF_OPEN_MAX_CALLS,
    )
    app.state.log_writer = AsyncLogWriter(
        max_queue_size=settings.LOG_QUEUE_MAX_SIZE,
        batch_size=settings.LOG_BATCH_SIZE,
        flush_interval=settings.LOG_FLUSH_INTERVAL_SECONDS,
    )
    app.state.started_at = time.time()

    # Middleware execution order (last added = outermost):
    # CORSMiddleware -> RequestLoggerMiddleware -> RateLimitMiddleware -> Routes
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(RequestLoggerMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-Request-ID",
            "X-Response-Time-Ms",
            "X-Upstream-Time-Ms",
            "X-Gateway-Overhead-Ms",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
            "X-RateLimit-Policy",
            "Retry-After",
        ],
    )

    # Routers
    app.include_router(auth_router)
    app.include_router(admin_router)
    app.include_router(gateway_router)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception("Unhandled error on %s %s: %s", request.method, request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "Internal gateway error.",
                "error": "internal_server_error",
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.get("/", tags=["System"], summary="Gateway service metadata")
    async def root() -> Dict[str, Any]:
        return {
            "service": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "environment": settings.ENVIRONMENT,
            "docs": "/docs",
            "health": "/health",
        }

    @app.get("/health", tags=["System"], summary="Gateway and dependency health check")
    async def health(request: Request) -> JSONResponse:
        db_manager: DatabaseManager = request.app.state.db_manager
        db_ok = await db_manager.ping()
        breakers: CircuitBreakerRegistry = request.app.state.circuit_breakers
        payload = {
            "status": "healthy" if db_ok else "degraded",
            "version": settings.APP_VERSION,
            "uptime_seconds": round(time.time() - request.app.state.started_at, 2),
            "database": {
                "backend": "mongomock" if db_manager.is_mock else "mongodb",
                "connected": db_ok,
            },
            "upstream_services": list(settings.UPSTREAM_SERVICES.keys()),
            "circuit_breakers": breakers.get_all_snapshots(),
        }
        code = status.HTTP_200_OK if db_ok else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(status_code=code, content=payload)

    return app


app = create_app()
