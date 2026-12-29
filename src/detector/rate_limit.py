"""Per-principal and per-IP rate limiting.

The default backend is an in-process sliding window. The project does not
use Redis, so the backend is selected through a small interface. If the
backend raises, the request is allowed and a warning is logged.
"""

from __future__ import annotations

import logging
import math
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from fastapi import HTTPException, Request, status

from detector.auth_log import log_auth_event
from detector.config import Settings, get_settings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    retry_after: int
    remaining: int


class RateLimitBackend(Protocol):
    def hit(self, key: str, limit: int, window_seconds: float) -> RateLimitDecision:
        """Record one attempt and report whether it is inside the window."""


class MemorySlidingWindowBackend:
    """Sliding window of timestamps, keyed by principal or client IP."""

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock if clock is not None else time.monotonic
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_seconds: float) -> RateLimitDecision:
        now = self._clock()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._events[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, math.ceil(bucket[0] + window_seconds - now))
                return RateLimitDecision(allowed=False, retry_after=retry_after, remaining=0)
            bucket.append(now)
            remaining = max(0, limit - len(bucket))
            return RateLimitDecision(allowed=True, retry_after=0, remaining=remaining)


_BACKENDS: dict[str, Callable[[], RateLimitBackend]] = {
    "memory": MemorySlidingWindowBackend,
}


def build_backend(name: str) -> RateLimitBackend:
    factory = _BACKENDS.get(name)
    if factory is None:
        raise RuntimeError(f"Unknown rate limit backend: {name}")
    return factory()


class RateLimiter:
    def __init__(
        self,
        backend: RateLimitBackend,
        *,
        enabled: bool,
        window_seconds: float,
        principal_limit: int,
        ip_limit: int,
    ) -> None:
        self.backend = backend
        self.enabled = enabled
        self.window_seconds = window_seconds
        self.principal_limit = principal_limit
        self.ip_limit = ip_limit

    def check(
        self, *, principal: str | None, client_ip: str, count_ip: bool = True
    ) -> RateLimitDecision:
        if not self.enabled:
            return RateLimitDecision(allowed=True, retry_after=0, remaining=self.ip_limit)
        decisions: list[RateLimitDecision] = []
        if count_ip:
            decisions.append(self._hit(f"ip:{client_ip}", self.ip_limit))
        if principal:
            decisions.append(self._hit(f"principal:{principal}", self.principal_limit))
        if not decisions:
            return RateLimitDecision(allowed=True, retry_after=0, remaining=self.ip_limit)
        denied = [item for item in decisions if not item.allowed]
        if not denied:
            remaining = min(item.remaining for item in decisions)
            return RateLimitDecision(allowed=True, retry_after=0, remaining=remaining)
        retry_after = max(item.retry_after for item in denied)
        return RateLimitDecision(allowed=False, retry_after=retry_after, remaining=0)

    def _hit(self, key: str, limit: int) -> RateLimitDecision:
        try:
            return self.backend.hit(key, limit, self.window_seconds)
        except Exception:
            logger.warning("rate limit backend failed; allowing request", exc_info=True)
            log_auth_event(
                "rate_limit_fail_open",
                reason="backend_unavailable",
                key_kind=key.split(":", 1)[0],
            )
            return RateLimitDecision(allowed=True, retry_after=0, remaining=limit)


def limiter_from_settings(settings: Settings | None = None) -> RateLimiter:
    current = settings if settings is not None else get_settings()
    return RateLimiter(
        build_backend(current.rate_limit_backend),
        enabled=current.rate_limit_enabled,
        window_seconds=current.rate_limit_window_seconds,
        principal_limit=current.rate_limit_principal_requests,
        ip_limit=current.rate_limit_ip_requests,
    )


def client_ip(request: Request) -> str:
    if request.client is None:
        return "unknown"
    return request.client.host


def enforce_rate_limit(request: Request, principal: str | None, *, count_ip: bool = True) -> None:
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is None:
        limiter = limiter_from_settings()
        request.app.state.rate_limiter = limiter
    decision = limiter.check(principal=principal, client_ip=client_ip(request), count_ip=count_ip)
    if decision.allowed:
        return
    log_auth_event(
        "rate_limited",
        reason="window_exceeded",
        path=request.url.path,
        method=request.method,
        subject=principal,
        client_ip=client_ip(request),
        retry_after=decision.retry_after,
    )
    raise HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Rate limit exceeded",
        headers={"Retry-After": str(decision.retry_after)},
    )
