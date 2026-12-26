"""Async structured request/response audit logging to MongoDB."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from typing import Any, Dict, List, Optional

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.database import utcnow

logger = logging.getLogger(__name__)


class AsyncLogWriter:
    """Non-blocking bounded queue batch writer for MongoDB audit logs."""

    def __init__(
        self,
        max_queue_size: int = 10_000,
        batch_size: int = 50,
        flush_interval: float = 0.5,
    ) -> None:
        self._queue: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(
            maxsize=max_queue_size
        )
        self._batch_size = batch_size
        self._flush_interval = flush_interval
        self._db: Any = None
        self._task: Optional[asyncio.Task[None]] = None
        self._running = False
        self.dropped_count = 0
        self.written_count = 0

    def bind_db(self, db: Any) -> None:
        self._db = db

    async def start(self, db: Any) -> None:
        self._db = db
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._worker(), name="audit-log-writer")

    def enqueue(self, document: Dict[str, Any]) -> None:
        """Enqueue a log document without blocking the HTTP response path."""
        try:
            self._queue.put_nowait(document)
        except asyncio.QueueFull:
            self.dropped_count += 1
            if self.dropped_count % 100 == 1:
                logger.warning(
                    "Audit log queue full; dropped %d entries so far.",
                    self.dropped_count,
                )

    async def _write_batch(self, batch: List[Dict[str, Any]]) -> None:
        if not batch or self._db is None:
            return
        try:
            await self._db["request_logs"].insert_many(batch, ordered=False)
            self.written_count += len(batch)
        except Exception as exc:
            logger.error("Failed to persist %d audit log records: %s", len(batch), exc)

    async def _worker(self) -> None:
        while self._running or not self._queue.empty():
            batch: List[Dict[str, Any]] = []
            try:
                first = await asyncio.wait_for(
                    self._queue.get(), timeout=self._flush_interval
                )
                batch.append(first)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

            while len(batch) < self._batch_size:
                try:
                    batch.append(self._queue.get_nowait())
                except asyncio.QueueEmpty:
                    break

            await self._write_batch(batch)

    async def flush(self) -> None:
        """Drain and persist all currently queued log records immediately."""
        batch: List[Dict[str, Any]] = []
        while True:
            try:
                batch.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        if batch:
            await self._write_batch(batch)

    async def stop(self) -> None:
        """Stop the background worker cleanly after flushing pending logs."""
        self._running = False
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        await self.flush()


def _extract_service_name(path: str) -> Optional[str]:
    prefix = "/api/v1/"
    if path.startswith(prefix):
        remainder = path[len(prefix) :]
        service = remainder.split("/", 1)[0].strip()
        return service or None
    return None


class RequestLoggerMiddleware:
    """Pure ASGI middleware injecting request IDs, timing headers, and audit logs."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        start_perf = time.perf_counter()
        headers_map = {k.lower(): v for k, v in scope.get("headers", [])}
        incoming_req_id = headers_map.get(b"x-request-id")
        request_id = (
            incoming_req_id.decode("latin-1").strip()
            if incoming_req_id
            else str(uuid.uuid4())
        )
        user_agent = headers_map.get(b"user-agent", b"").decode("latin-1")

        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        state["request_start_perf"] = start_perf
        if "client_ip" not in state:
            forwarded = headers_map.get(b"x-forwarded-for")
            if forwarded:
                state["client_ip"] = forwarded.decode("latin-1").split(",")[0].strip()
            else:
                client = scope.get("client")
                state["client_ip"] = str(client[0]) if client and client[0] else "unknown"

        status_code = 500
        response_size = 0
        error_msg: Optional[str] = None

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code, response_size
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                elapsed_ms = round((time.perf_counter() - start_perf) * 1000, 3)
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode("latin-1")))
                headers.append(
                    (b"x-response-time-ms", f"{elapsed_ms:.3f}".encode("latin-1"))
                )
                message = {**message, "headers": headers}
            elif message["type"] == "http.response.body":
                response_size += len(message.get("body", b""))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:
            error_msg = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            total_ms = round((time.perf_counter() - start_perf) * 1000, 3)
            upstream_ms = state.get("upstream_latency_ms")
            if isinstance(upstream_ms, (int, float)):
                overhead_ms = round(max(0.0, total_ms - upstream_ms), 3)
            else:
                overhead_ms = total_ms

            path = scope.get("path", "")
            query_raw = scope.get("query_string", b"")
            log_doc: Dict[str, Any] = {
                "request_id": request_id,
                "timestamp": utcnow(),
                "method": scope.get("method", "GET"),
                "path": path,
                "query_params": query_raw.decode("latin-1") if query_raw else "",
                "service": _extract_service_name(path),
                "status_code": status_code,
                "latency_ms": total_ms,
                "upstream_latency_ms": upstream_ms,
                "gateway_overhead_ms": overhead_ms,
                "client_ip": state.get("client_ip", "unknown"),
                "user_id": state.get("user_id"),
                "user_email": state.get("user_email"),
                "user_role": state.get("user_role"),
                "user_agent": user_agent,
                "response_size_bytes": response_size,
                "rate_limited": bool(state.get("rate_limited", False)),
                "error": error_msg or state.get("proxy_error"),
            }

            app = scope.get("app")
            if app is not None and hasattr(app.state, "log_writer"):
                app.state.log_writer.enqueue(log_doc)
