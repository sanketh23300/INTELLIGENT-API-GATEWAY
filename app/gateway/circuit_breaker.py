"""Per-service circuit breaker implementation for resilient upstream routing."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitOpenError(Exception):
    """Raised when a circuit breaker blocks traffic to an unhealthy upstream."""

    def __init__(self, service: str, retry_after: float) -> None:
        self.service = service
        self.retry_after = max(1, int(retry_after) + 1)
        super().__init__(
            f"Circuit breaker is OPEN for service '{service}'. "
            f"Retry after {self.retry_after}s."
        )


@dataclass
class CircuitBreaker:
    """State-machine circuit breaker (CLOSED -> OPEN -> HALF_OPEN -> CLOSED)."""

    service: str
    failure_threshold: int = 5
    recovery_timeout: float = 30.0
    half_open_max_calls: int = 2

    state: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    total_requests: int = 0
    total_failures: int = 0
    total_short_circuited: int = 0
    half_open_calls: int = 0
    opened_at: Optional[float] = None
    last_failure_at: Optional[float] = None
    last_error: Optional[str] = None
    _opened_at_mono: Optional[float] = field(default=None, repr=False)

    def can_execute(self) -> tuple[bool, float]:
        """Return (allowed, retry_after_seconds) for an incoming call."""
        now_mono = time.monotonic()

        if self.state == CircuitState.CLOSED:
            return True, 0.0

        if self.state == CircuitState.OPEN:
            elapsed = now_mono - (self._opened_at_mono or now_mono)
            if elapsed >= self.recovery_timeout:
                self.state = CircuitState.HALF_OPEN
                self.half_open_calls = 1
                return True, 0.0
            remaining = max(0.0, self.recovery_timeout - elapsed)
            self.total_short_circuited += 1
            return False, remaining

        # HALF_OPEN: allow bounded probe traffic
        if self.half_open_calls < self.half_open_max_calls:
            self.half_open_calls += 1
            return True, 0.0
        self.total_short_circuited += 1
        return False, 1.0

    def record_success(self) -> None:
        self.total_requests += 1
        self.consecutive_failures = 0
        self.last_error = None
        if self.state in (CircuitState.HALF_OPEN, CircuitState.OPEN):
            self.state = CircuitState.CLOSED
            self.opened_at = None
            self._opened_at_mono = None
            self.half_open_calls = 0

    def record_failure(self, error: Optional[str] = None) -> None:
        self.total_requests += 1
        self.total_failures += 1
        self.consecutive_failures += 1
        self.last_failure_at = time.time()
        self.last_error = error

        if self.state == CircuitState.HALF_OPEN:
            self._trip()
        elif (
            self.state == CircuitState.CLOSED
            and self.consecutive_failures >= self.failure_threshold
        ):
            self._trip()

    def _trip(self) -> None:
        self.state = CircuitState.OPEN
        self.opened_at = time.time()
        self._opened_at_mono = time.monotonic()
        self.half_open_calls = 0

    def reset(self) -> None:
        self.state = CircuitState.CLOSED
        self.consecutive_failures = 0
        self.half_open_calls = 0
        self.opened_at = None
        self._opened_at_mono = None
        self.last_error = None

    def snapshot(self) -> Dict[str, Any]:
        return {
            "service": self.service,
            "state": self.state.value,
            "consecutive_failures": self.consecutive_failures,
            "failure_threshold": self.failure_threshold,
            "recovery_timeout_seconds": self.recovery_timeout,
            "total_requests": self.total_requests,
            "total_failures": self.total_failures,
            "total_short_circuited": self.total_short_circuited,
            "last_error": self.last_error,
        }


class CircuitBreakerRegistry:
    """Manages one circuit breaker instance per upstream service."""

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        half_open_max_calls: int = 2,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout
        self._half_open_max_calls = half_open_max_calls
        self._breakers: Dict[str, CircuitBreaker] = {}

    def get(self, service: str) -> CircuitBreaker:
        breaker = self._breakers.get(service)
        if breaker is None:
            breaker = CircuitBreaker(
                service=service,
                failure_threshold=self._failure_threshold,
                recovery_timeout=self._recovery_timeout,
                half_open_max_calls=self._half_open_max_calls,
            )
            self._breakers[service] = breaker
        return breaker

    def get_all_snapshots(self) -> Dict[str, Dict[str, Any]]:
        return {name: cb.snapshot() for name, cb in self._breakers.items()}

    def reset_all(self) -> None:
        for cb in self._breakers.values():
            cb.reset()
