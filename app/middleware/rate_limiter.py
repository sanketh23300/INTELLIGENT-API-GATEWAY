"""Sliding-window per-user and per-IP rate limiting middleware.

Provides an async Redis-compatible store interface backed by an in-memory
sliding-window implementation for zero-config deployments and testing.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.auth.jwt_handler import TokenError, decode_token
from app.config import Settings


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a single rate-limit quota check."""

    allowed: bool
    key: str
    limit: int
    remaining: int
    reset_at: int
    retry_after: int
    current_count: int
    window_seconds: int


class RateLimitStore(ABC):
    """Abstract async rate-limit backend (Redis-compatible interface)."""

    @abstractmethod
    async def check_and_increment(
        self, key: str, limit: int, window_seconds: int
    ) -> RateLimitResult:
        """Record a hit for key and return whether the request is permitted."""

    @abstractmethod
    async def get_all_usage(self) -> List[Dict[str, Any]]:
        """Return active bucket snapshots for admin monitoring."""

    @abstractmethod
    async def reset_key(self, key: str) -> bool:
        """Clear usage history for a single rate-limit key."""

    @abstractmethod
    async def reset_all(self) -> None:
        """Clear all tracked rate-limit buckets and violation counters."""


class InMemorySlidingWindowStore(RateLimitStore):
    """Thread/task-safe sliding-window log rate limiter backed by memory."""

    def __init__(self, max_keys: int = 50_000) -> None:
        self._buckets: Dict[str, Deque[float]] = {}
        self._meta: Dict[str, Dict[str, Any]] = {}
        self._lock = asyncio.Lock()
        self._max_keys = max_keys

    def _prune_bucket(
        self, timestamps: Deque[float], window_start: float
    ) -> None:
        while timestamps and timestamps[0] <= window_start:
            timestamps.popleft()

    def _prune_stale_keys(self, now_mono: float) -> None:
        stale = []
        for key, dq in self._buckets.items():
            window = self._meta.get(key, {}).get("window_seconds", 60)
            self._prune_bucket(dq, now_mono - window)
            if not dq:
                stale.append(key)
        for key in stale:
            self._buckets.pop(key, None)
            self._meta.pop(key, None)

    async def check_and_increment(
        self, key: str, limit: int, window_seconds: int
    ) -> RateLimitResult:
        now_mono = time.monotonic()
        now_wall = time.time()
        window_start = now_mono - window_seconds

        async with self._lock:
            if len(self._buckets) > self._max_keys and key not in self._buckets:
                self._prune_stale_keys(now_mono)

            dq = self._buckets.get(key)
            if dq is None:
                dq = deque()
                self._buckets[key] = dq

            meta = self._meta.setdefault(
                key,
                {
                    "limit": limit,
                    "window_seconds": window_seconds,
                    "violations": 0,
                    "last_seen": now_wall,
                },
            )
            meta["limit"] = limit
            meta["window_seconds"] = window_seconds
            meta["last_seen"] = now_wall

            self._prune_bucket(dq, window_start)
            current = len(dq)

            if current >= limit:
                meta["violations"] += 1
                oldest = dq[0]
                retry_after = max(1, math.ceil((oldest + window_seconds) - now_mono))
                reset_at = int(math.ceil(now_wall + retry_after))
                return RateLimitResult(
                    allowed=False,
                    key=key,
                    limit=limit,
                    remaining=0,
                    reset_at=reset_at,
                    retry_after=retry_after,
                    current_count=current,
                    window_seconds=window_seconds,
                )

            dq.append(now_mono)
            new_count = current + 1
            oldest = dq[0]
            reset_in = max(1, math.ceil((oldest + window_seconds) - now_mono))
            reset_at = int(math.ceil(now_wall + reset_in))
            return RateLimitResult(
                allowed=True,
                key=key,
                limit=limit,
                remaining=max(0, limit - new_count),
                reset_at=reset_at,
                retry_after=0,
                current_count=new_count,
                window_seconds=window_seconds,
            )

    async def get_all_usage(self) -> List[Dict[str, Any]]:
        now_mono = time.monotonic()
        results: List[Dict[str, Any]] = []

        async with self._lock:
            for key, dq in list(self._buckets.items()):
                meta = self._meta.get(key, {})
                window = int(meta.get("window_seconds", 60))
                limit = int(meta.get("limit", 60))
                violations = int(meta.get("violations", 0))

                self._prune_bucket(dq, now_mono - window)
                count = len(dq)
                if count == 0 and violations == 0:
                    continue

                reset_in = (
                    max(0, math.ceil((dq[0] + window) - now_mono)) if dq else 0
                )
                results.append(
                    {
                        "key": key,
                        "scope": "user" if key.startswith("user:") else "ip",
                        "current_requests": count,
                        "limit": limit,
                        "remaining": max(0, limit - count),
                        "window_seconds": window,
                        "utilization_pct": round((count / limit) * 100, 1)
                        if limit > 0
                        else 0.0,
                        "resets_in_seconds": reset_in,
                        "violations_429": violations,
                    }
                )

        results.sort(key=lambda item: (-item["violations_429"], -item["current_requests"]))
        return results

    async def reset_key(self, key: str) -> bool:
        async with self._lock:
            existed = key in self._buckets or key in self._meta
            self._buckets.pop(key, None)
            self._meta.pop(key, None)
            return existed

    async def reset_all(self) -> None:
        async with self._lock:
            self._buckets.clear()
            self._meta.clear()


def _extract_client_ip(scope: Scope, headers: Dict[bytes, bytes]) -> str:
    forwarded = headers.get(b"x-forwarded-for")
    if forwarded:
        first_ip = forwarded.decode("latin-1").split(",")[0].strip()
        if first_ip:
            return first_ip
    client = scope.get("client")
    if client and client[0]:
        return str(client[0])
    return "unknown"


def _resolve_key_and_limit(
    headers: Dict[bytes, bytes],
    client_ip: str,
    settings: Settings,
    state: Dict[str, Any],
) -> Tuple[str, int]:
    """Derive rate-limit bucket key and quota from Bearer JWT or client IP."""
    auth_header = headers.get(b"authorization")
    if auth_header:
        parts = auth_header.decode("latin-1").split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1].strip()
            try:
                payload = decode_token(
                    token, settings=settings, expected_type="access"
                )
                user_id = str(payload["sub"])
                role = str(payload.get("role", "user"))
                state["user_id"] = user_id
                state["user_email"] = str(payload.get("email", ""))
                state["user_role"] = role
                state["token_jti"] = str(payload["jti"])

                limit = settings.RATE_LIMIT_REQUESTS
                if role == "admin":
                    limit = limit * settings.RATE_LIMIT_ADMIN_MULTIPLIER
                return f"user:{user_id}", limit
            except TokenError:
                # Fall back to IP limit; route dependency handles 401.
                pass

    return f"ip:{client_ip}", settings.RATE_LIMIT_IP_REQUESTS


class RateLimitMiddleware:
    """Pure ASGI sliding-window rate-limiting middleware."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        app = scope.get("app")
        if app is None or not hasattr(app.state, "rate_limiter"):
            await self.app(scope, receive, send)
            return

        settings: Settings = app.state.settings
        store: RateLimitStore = app.state.rate_limiter
        path: str = scope.get("path", "")
        method: str = scope.get("method", "GET")

        if method == "OPTIONS" or path in settings.RATE_LIMIT_EXEMPT_PATHS:
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        headers_map = {k.lower(): v for k, v in scope.get("headers", [])}
        client_ip = _extract_client_ip(scope, headers_map)
        state["client_ip"] = client_ip

        key, limit = _resolve_key_and_limit(headers_map, client_ip, settings, state)
        result = await store.check_and_increment(
            key=key,
            limit=limit,
            window_seconds=settings.RATE_LIMIT_WINDOW_SECONDS,
        )

        rate_headers: List[Tuple[bytes, bytes]] = [
            (b"x-ratelimit-limit", str(result.limit).encode("latin-1")),
            (b"x-ratelimit-remaining", str(result.remaining).encode("latin-1")),
            (b"x-ratelimit-reset", str(result.reset_at).encode("latin-1")),
            (
                b"x-ratelimit-policy",
                f"{result.limit};w={result.window_seconds}".encode("latin-1"),
            ),
        ]

        if not result.allowed:
            state["rate_limited"] = True
            body = json.dumps(
                {
                    "detail": "Rate limit exceeded. Please retry later.",
                    "error": "too_many_requests",
                    "limit": result.limit,
                    "window_seconds": result.window_seconds,
                    "retry_after": result.retry_after,
                }
            ).encode("utf-8")
            response_headers = rate_headers + [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("latin-1")),
                (b"retry-after", str(result.retry_after).encode("latin-1")),
            ]
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": response_headers,
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        async def send_with_rate_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.extend(rate_headers)
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_rate_headers)
