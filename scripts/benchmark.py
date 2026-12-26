"""Async load-testing benchmark for Intelligent API Gateway.

Measures throughput (RPS), end-to-end latency (p50/p95/p99), and gateway
routing overhead (p50/p95/p99 from X-Gateway-Overhead-Ms).

Usage:
    # Self-contained run (launches real local Uvicorn gateway + mock upstream)
    python scripts/benchmark.py

    # Against an already-running gateway (e.g., Docker Compose)
    python scripts/benchmark.py --url http://localhost:8000 --requests 1000 --concurrency 50
"""

from __future__ import annotations

import argparse
import asyncio
import math
import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import List, Optional, Tuple

import httpx
import uvicorn

# Ensure project root is importable when invoked as `python scripts/benchmark.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_health(url: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Server at {url} did not become healthy within {timeout}s.")


class _BackgroundServer:
    """Runs a Uvicorn ASGI app on a daemon thread for real HTTP benchmarks."""

    def __init__(self, app, port: int) -> None:
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
            access_log=False,
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.port = port

    def start(self) -> None:
        self.thread.start()
        _wait_for_health(f"http://127.0.0.1:{self.port}/health")

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return ordered[lo]
    frac = idx - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


async def _obtain_token(client: httpx.AsyncClient, base_url: str) -> str:
    email = "bench@example.com"
    password = "BenchPassword123!"
    reg_resp = await client.post(
        f"{base_url}/auth/register",
        json={"email": email, "password": password, "full_name": "Benchmark User"},
    )
    if reg_resp.status_code not in (201, 409):
        raise RuntimeError(f"Registration failed: {reg_resp.status_code} {reg_resp.text}")

    login_resp = await client.post(
        f"{base_url}/auth/login",
        json={"email": email, "password": password},
    )
    if login_resp.status_code != 200:
        raise RuntimeError(f"Login failed: {login_resp.status_code} {login_resp.text}")
    return str(login_resp.json()["access_token"])


async def run_benchmark(
    base_url: str,
    target_path: str,
    total_requests: int,
    concurrency: int,
    warmup_requests: int,
    bearer_token: Optional[str] = None,
) -> dict:
    limits = httpx.Limits(
        max_connections=max(concurrency * 2, 100),
        max_keepalive_connections=max(concurrency, 50),
    )
    async with httpx.AsyncClient(limits=limits, timeout=15.0) as client:
        token = bearer_token or await _obtain_token(client, base_url)
        headers = {"Authorization": f"Bearer {token}"}
        url = f"{base_url.rstrip('/')}/{target_path.lstrip('/')}"

        # Warm up connection pools and JIT/caches
        for _ in range(warmup_requests):
            await client.get(url, headers=headers)

        semaphore = asyncio.Semaphore(concurrency)
        latencies_ms: List[float] = []
        overheads_ms: List[float] = []
        successes = 0
        failures = 0
        status_counts: dict[int, int] = {}

        async def worker() -> None:
            nonlocal successes, failures
            async with semaphore:
                t0 = time.perf_counter()
                try:
                    resp = await client.get(url, headers=headers)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    status_counts[resp.status_code] = (
                        status_counts.get(resp.status_code, 0) + 1
                    )
                    if resp.status_code == 200:
                        successes += 1
                        latencies_ms.append(elapsed_ms)
                        ovh_hdr = resp.headers.get("x-gateway-overhead-ms")
                        if ovh_hdr is not None:
                            try:
                                overheads_ms.append(float(ovh_hdr))
                            except ValueError:
                                pass
                    else:
                        failures += 1
                except Exception:
                    failures += 1

        bench_start = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(total_requests)))
        duration_s = max(time.perf_counter() - bench_start, 1e-9)

    rps = successes / duration_s
    return {
        "total_requests": total_requests,
        "concurrency": concurrency,
        "successes": successes,
        "failures": failures,
        "status_counts": status_counts,
        "duration_seconds": duration_s,
        "rps": rps,
        "latency_p50": _percentile(latencies_ms, 50),
        "latency_p95": _percentile(latencies_ms, 95),
        "latency_p99": _percentile(latencies_ms, 99),
        "latency_avg": sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0,
        "overhead_p50": _percentile(overheads_ms, 50),
        "overhead_p95": _percentile(overheads_ms, 95),
        "overhead_p99": _percentile(overheads_ms, 99),
        "overhead_avg": sum(overheads_ms) / len(overheads_ms) if overheads_ms else 0.0,
    }


def _print_report(results: dict, rps_target: float, overhead_target_ms: float) -> bool:
    rps_pass = results["rps"] >= rps_target
    ovh_pass = results["overhead_p95"] <= overhead_target_ms

    print("\n" + "=" * 64)
    print("  INTELLIGENT API GATEWAY - LOAD BENCHMARK RESULTS")
    print("=" * 64)
    print(f"  Requests       : {results['total_requests']} (concurrency={results['concurrency']})")
    print(f"  Succeeded      : {results['successes']} | Failed: {results['failures']}")
    print(f"  Status Codes   : {results['status_counts']}")
    print(f"  Duration       : {results['duration_seconds']:.3f}s")
    print(f"  Throughput     : {results['rps']:.1f} req/s  (target >= {rps_target:.0f}) [{'PASS' if rps_pass else 'FAIL'}]")
    print("-" * 64)
    print(
        f"  E2E Latency    : avg={results['latency_avg']:.2f}ms | "
        f"p50={results['latency_p50']:.2f}ms | "
        f"p95={results['latency_p95']:.2f}ms | "
        f"p99={results['latency_p99']:.2f}ms"
    )
    print(
        f"  GW Overhead    : avg={results['overhead_avg']:.2f}ms | "
        f"p50={results['overhead_p50']:.2f}ms | "
        f"p95={results['overhead_p95']:.2f}ms | "
        f"p99={results['overhead_p99']:.2f}ms  "
        f"(target < {overhead_target_ms:.0f}ms) [{'PASS' if ovh_pass else 'FAIL'}]"
    )
    print("=" * 64 + "\n")
    return rps_pass and ovh_pass


def _start_local_stack() -> Tuple[_BackgroundServer, _BackgroundServer, str]:
    from app.config import Settings
    from app.main import create_app
    from mock_upstream.service import app as upstream_app

    upstream_port = _free_port()
    gateway_port = _free_port()

    upstream_srv = _BackgroundServer(upstream_app, upstream_port)
    upstream_srv.start()

    settings = Settings(
        USE_MOCK_DB=True,
        ALLOW_MOCK_FALLBACK=True,
        RATE_LIMIT_REQUESTS=100_000,
        RATE_LIMIT_IP_REQUESTS=100_000,
        UPSTREAM_SERVICES={
            "users": f"http://127.0.0.1:{upstream_port}",
            "orders": f"http://127.0.0.1:{upstream_port}",
            "mock": f"http://127.0.0.1:{upstream_port}",
        },
        UPSTREAM_MAX_CONNECTIONS=300,
        UPSTREAM_MAX_KEEPALIVE=150,
    )
    gateway_app = create_app(settings_override=settings)
    gateway_srv = _BackgroundServer(gateway_app, gateway_port)
    gateway_srv.start()

    return gateway_srv, upstream_srv, f"http://127.0.0.1:{gateway_port}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark Intelligent API Gateway")
    parser.add_argument("--url", type=str, default=None, help="Target gateway base URL")
    parser.add_argument("--path", type=str, default="/api/v1/users/users", help="Proxied path")
    parser.add_argument("--requests", type=int, default=600, help="Total requests")
    parser.add_argument("--concurrency", type=int, default=40, help="Max concurrent requests")
    parser.add_argument("--warmup", type=int, default=20, help="Warmup requests")
    parser.add_argument("--token", type=str, default=None, help="Optional pre-issued Bearer JWT")
    parser.add_argument("--rps-target", type=float, default=200.0)
    parser.add_argument("--overhead-target", type=float, default=45.0)
    args = parser.parse_args()

    gateway_srv: Optional[_BackgroundServer] = None
    upstream_srv: Optional[_BackgroundServer] = None

    try:
        if args.url:
            base_url = args.url
            print(f"Benchmarking live gateway at {base_url}{args.path} ...")
        else:
            print("Launching local Uvicorn gateway + mock upstream for benchmark...")
            gateway_srv, upstream_srv, base_url = _start_local_stack()
            print(f"Benchmarking {base_url}{args.path} ...")

        results = asyncio.run(
            run_benchmark(
                base_url=base_url,
                target_path=args.path,
                total_requests=args.requests,
                concurrency=args.concurrency,
                warmup_requests=args.warmup,
                bearer_token=args.token,
            )
        )
        passed = _print_report(results, args.rps_target, args.overhead_target)
        return 0 if passed else 1
    finally:
        if gateway_srv is not None:
            gateway_srv.stop()
        if upstream_srv is not None:
            upstream_srv.stop()


if __name__ == "__main__":
    raise SystemExit(main())
