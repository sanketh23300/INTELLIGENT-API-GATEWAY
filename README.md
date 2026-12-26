# Intelligent API Gateway

A production-ready, asynchronous API Gateway built with **Python 3.11+**, **FastAPI**, **HTTPX**, and **MongoDB**. It provides centralized JWT authentication, RBAC, sliding-window rate limiting, dynamic reverse-proxy routing with per-service circuit breakers, structured async audit logging, and real-time admin observability endpoints.

---

## Architecture

```mermaid
flowchart LR
    Client["Client / App"] --> CORS["CORS Middleware"]
    CORS --> Logger["RequestLoggerMiddleware<br/>(X-Request-ID, timing)"]
    Logger --> RateLimit["RateLimitMiddleware<br/>(Sliding Window: User / IP)"]
    RateLimit -->|429 + Retry-After| Client
    RateLimit --> Router{"FastAPI Router"}

    Router -->|/auth/*| Auth["Auth Module<br/>(JWT HS256, bcrypt, Rotation)"]
    Router -->|/admin/*| Admin["Admin Monitoring<br/>(RBAC: admin)"]
    Router -->|/api/v1/{service}/*| Proxy["Reverse Proxy<br/>(Pooled HTTPX AsyncClient)"]

    Proxy --> CB["Circuit Breaker<br/>(CLOSED / OPEN / HALF_OPEN)"]
    CB -->|503 if OPEN| Client
    CB -->|Injected X-Gateway-* headers| Upstream["Upstream Microservices<br/>(mock_upstream)"]

    Logger -.->|Bounded Async Queue| Mongo[("MongoDB<br/>(Motor / mongomock-motor)")]
    Auth --> Mongo
    Admin --> Mongo
```

---

## Key Features

- **Authentication & RBAC (`app/auth/`):**
  - HS256 JWT access & refresh token pair with `jti` tracking, expiry validation, and **refresh token rotation**.
  - Password hashing with `bcrypt` offloaded via `asyncio.to_thread` to keep the event loop non-blocking.
  - Token revocation persisted in MongoDB (`revoked_tokens` with TTL index) plus an in-memory fast-path cache.
  - Strict role-based access control (`user`, `admin`); self-registration always assigns `user` to prevent privilege escalation.
- **Sliding-Window Rate Limiting (`app/middleware/rate_limiter.py`):**
  - Pure ASGI middleware for minimal overhead.
  - Redis-compatible async `RateLimitStore` interface with zero-config `InMemorySlidingWindowStore` backend.
  - Per-user quotas for authenticated traffic (with configurable admin multiplier) and per-IP quotas for anonymous requests.
  - Emits `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, `X-RateLimit-Policy`, and HTTP `429` with `Retry-After`.
- **Dynamic Reverse Proxy & Circuit Breaker (`app/gateway/`):**
  - Pooled `httpx.AsyncClient` forwarding `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, and `OPTIONS` to `/api/v1/{service}/{path:path}`.
  - Strips RFC 7230 hop-by-hop headers, rejects path traversal (`..` / scheme smuggling), and injects trusted identity & trace headers (`X-Gateway-User-Id`, `X-Gateway-User-Email`, `X-Gateway-User-Role`, `X-Gateway-Service`, `X-Request-ID`, `X-Forwarded-For`).
  - Per-service circuit breaker (`CLOSED` -> `OPEN` -> `HALF_OPEN` -> `CLOSED`) returning `504` on timeout, `502` on upstream connection failure, and `503` + `Retry-After` when open. Upstream `4xx` responses do not trip the breaker.
- **Async Audit Logging & Admin Monitoring (`app/middleware/request_logger.py`, `app/admin/`):**
  - Bounded `asyncio.Queue` batch writer flushes structured logs to MongoDB without blocking responses (captures 429s, timing breakdown, and gateway overhead).
  - Admin endpoints (`/admin/logs`, `/admin/metrics`, `/admin/rate-limits`, `DELETE /admin/rate-limits/{key}`) protected by `require_admin`.
- **Zero-Config Local & Test Execution:**
  - Automatically falls back to `mongomock-motor` when `USE_MOCK_DB=true` or MongoDB is unreachable (`ALLOW_MOCK_FALLBACK=true`).

---

## Project Structure

```text
intelligent-api-gateway/
├── app/
│   ├── __init__.py
│   ├── main.py                  # FastAPI app factory, lifespan events, middleware order
│   ├── config.py                # Pydantic BaseSettings (.env configuration)
│   ├── database.py              # Async MongoDB connection, indexes & mock fallback
│   ├── auth/
│   │   ├── jwt_handler.py       # Token creation, verification, revocation cache & bcrypt
│   │   ├── dependencies.py      # Bearer auth & RBAC dependencies
│   │   └── router.py            # /auth/register, /login, /refresh, /logout, /me
│   ├── middleware/
│   │   ├── rate_limiter.py      # Pure ASGI sliding-window rate limiter middleware
│   │   └── request_logger.py    # Non-blocking async batch audit logger to MongoDB
│   ├── gateway/
│   │   ├── router.py            # Dynamic reverse-proxy routing (/api/v1/{service}/...)
│   │   └── circuit_breaker.py   # Per-service circuit breaker state machine
│   └── admin/
│       └── router.py            # /admin/logs, /admin/metrics, /admin/rate-limits
├── mock_upstream/
│   └── service.py               # Mock downstream service (/users, /orders, /echo, /slow, /error)
├── tests/
│   ├── conftest.py              # Async client, mock MongoDB & JWT fixtures
│   ├── test_auth.py             # Auth, rotation, revocation, expiry & RBAC tests
│   ├── test_rate_limiter.py     # Per-IP/user quota, window reset & 429 header tests
│   ├── test_gateway_proxy.py    # Forwarding, header injection, 502/504 & breaker tests
│   └── test_logging_admin.py    # Audit log schema, metrics, DB fallback & pagination tests
├── scripts/
│   └── benchmark.py             # Async load test measuring RPS & p50/p95/p99 overhead
├── .env.example
├── pytest.ini
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## Quickstart

### 1. Local Setup (with Virtual Environment)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
Copy-Item .env.example .env       # macOS/Linux: cp .env.example .env
```

Start the mock upstream microservice (Terminal 1):

```powershell
uvicorn mock_upstream.service:app --host 127.0.0.1 --port 8001
```

Start the API Gateway (Terminal 2 — uses MongoDB if running, otherwise auto-falls back to `mongomock-motor`):

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open interactive API docs at `http://localhost:8000/docs`.

### 2. Docker Compose (Gateway + MongoDB 7 + Mock Upstream)

```bash
docker compose up --build -d
```

Check health:

```bash
curl http://localhost:8000/health
```

Default seeded admin in Docker Compose: `admin@gateway.local` / `AdminPass123!` (override via `DEFAULT_ADMIN_EMAIL` / `DEFAULT_ADMIN_PASSWORD` in `.env`).

---

## API Reference

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Public | Gateway metadata |
| `GET` | `/health` | Public | DB status, registered services, circuit breakers |
| `POST` | `/auth/register` | Public | Register a new `user` account |
| `POST` | `/auth/login` | Public | Issue access + refresh JWT pair |
| `POST` | `/auth/refresh` | Refresh JWT | Rotate refresh token & issue new token pair |
| `POST` | `/auth/logout` | Access JWT | Revoke access token (and optional refresh token) |
| `GET` | `/auth/me` | Access JWT | Get authenticated user profile |
| `ANY` | `/api/v1/{service}/{path}` | Access JWT | Reverse-proxy to upstream service (`users`, `orders`, `mock`) |
| `GET` | `/admin/logs` | `admin` | Filterable, paginated MongoDB audit logs |
| `GET` | `/admin/metrics` | `admin` | Traffic, error rates, latency percentiles & breakers |
| `GET` | `/admin/rate-limits` | `admin` | Active sliding-window buckets & 429 violations |
| `DELETE` | `/admin/rate-limits/{key}` | `admin` | Reset a specific rate-limit bucket |

---

## Testing & Verification

Run the full async pytest suite with coverage:

```powershell
pytest --cov=app --cov-report=term-missing
```

Run the self-contained async load benchmark (launches real local Uvicorn servers for both gateway and mock upstream):

```powershell
python scripts/benchmark.py --requests 600 --concurrency 40
```

Or target a live deployment (e.g., Docker Compose):

```powershell
python scripts/benchmark.py --url http://localhost:8000 --requests 1000 --concurrency 50
```

### Benchmark Results

Measured locally with `python scripts/benchmark.py --requests 600 --concurrency 40` against real Uvicorn HTTP/1.1 servers (Python 3.11.9, Windows):

| Metric | Target | Measured | Status |
| :--- | :--- | :--- | :--- |
| Requests Succeeded | 100% | `600 / 600` (0 errors) | PASS |
| Throughput | >= 200 req/s | **270.7 req/s** | PASS |
| Gateway Overhead (avg) | < 45 ms | **0.34 ms** | PASS |
| Gateway Overhead (p50) | < 45 ms | **0.30 ms** | PASS |
| Gateway Overhead (p95) | < 45 ms | **0.49 ms** | PASS |
| Gateway Overhead (p99) | < 45 ms | **0.87 ms** | PASS |

---

## Security & Design Notes

- **Secret management:** Always override `JWT_SECRET_KEY` with a 256-bit cryptographically random value in production.
- **No self-escalation:** `/auth/register` always creates `role="user"`. Admin accounts are seeded via environment configuration or database provisioning.
- **Zero-blocking hot path:** Pure ASGI middlewares, pooled keep-alive `httpx.AsyncClient`, in-memory JTI revocation cache, and queued batch log flushing keep per-request gateway overhead under 1 ms at p99.
- **Redis-ready rate limiting:** Swap `InMemorySlidingWindowStore` for a Redis implementation conforming to `RateLimitStore` for multi-instance horizontal scaling without changing middleware or admin endpoints.
