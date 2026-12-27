"""Configurable fixed-window rate limiter with Redis support and fail-closed production semantics."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Protocol

_DEV_ENVIRONMENTS = {"development", "dev", "local", "test"}

# Atomic fixed-window increment + expiry Lua script (returns {current_count, pttl_ms}).
_ATOMIC_INCR_LUA = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local pttl = redis.call('PTTL', KEYS[1])
if pttl < 0 then
    redis.call('PEXPIRE', KEYS[1], ARGV[1])
    pttl = tonumber(ARGV[1])
end
return {current, pttl}
"""


@dataclass(frozen=True)
class RateLimitPolicy:
    name: str
    limit: int
    window_seconds: int


AUTH_RATE_LIMIT_POLICY = RateLimitPolicy(name="auth", limit=10, window_seconds=60)
GATEWAY_RATE_LIMIT_POLICY = RateLimitPolicy(name="gateway", limit=60, window_seconds=60)
DEFAULT_RATE_LIMIT_POLICY = RateLimitPolicy(name="default", limit=120, window_seconds=60)


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


class RateLimiterProtocol(Protocol):
    backend_name: str

    def check(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        ...

    def ping(self) -> bool:
        ...

    def close(self) -> None:
        ...


def _digest_identifier(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def build_rate_limit_key(
    policy: str,
    *,
    tenant_id: str | None = None,
    actor_id: str | None = None,
    client_ip: str | None = None,
    namespace: str = "pg:rl",
) -> str:
    """Build a privacy-preserving Redis key without storing raw IPs, emails, tokens, or PII."""
    parts = [namespace, policy]
    if tenant_id:
        parts.append("t:" + _digest_identifier(tenant_id))
    if actor_id:
        parts.append("u:" + _digest_identifier(actor_id))
    elif client_ip:
        parts.append("ip:" + _digest_identifier(client_ip))
    else:
        parts.append("anon")
    return ":".join(parts)


class InMemoryRateLimiter:
    """Thread-safe fixed-window limiter for local development and unit tests.

    NOT suitable for multi-worker production; use Redis in production deployments.
    """

    backend_name = "in_memory_dev"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: dict[str, tuple[int, float]] = {}

    def check(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        if limit <= 0 or window_seconds <= 0:
            raise ValueError("limit and window_seconds must be positive integers.")
        now = time.monotonic()
        with self._lock:
            count, reset_at = self._windows.get(key, (0, now + window_seconds))
            if now >= reset_at:
                count = 0
                reset_at = now + window_seconds
            if count >= limit:
                retry_after = max(1, int(reset_at - now) + 1)
                return RateLimitResult(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    retry_after_seconds=retry_after,
                )
            count += 1
            self._windows[key] = (count, reset_at)
            return RateLimitResult(
                allowed=True,
                limit=limit,
                remaining=max(0, limit - count),
                retry_after_seconds=0,
            )

    def ping(self) -> bool:
        return True

    def close(self) -> None:
        with self._lock:
            self._windows.clear()


class RedisRateLimiter:
    """Atomic distributed fixed-window rate limiter backed by Redis Lua script."""

    backend_name = "redis"

    def __init__(self, client: Any) -> None:
        self._client = client

    def check(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        if limit <= 0 or window_seconds <= 0:
            raise ValueError("limit and window_seconds must be positive integers.")
        window_ms = int(window_seconds * 1000)
        raw = self._client.eval(_ATOMIC_INCR_LUA, 1, key, window_ms)
        count = int(raw[0])
        pttl_ms = max(0, int(raw[1]))
        if count > limit:
            retry_after = max(1, (pttl_ms + 999) // 1000)
            return RateLimitResult(
                allowed=False,
                limit=limit,
                remaining=0,
                retry_after_seconds=retry_after,
            )
        return RateLimitResult(
            allowed=True,
            limit=limit,
            remaining=max(0, limit - count),
            retry_after_seconds=0,
        )

    def ping(self) -> bool:
        try:
            return bool(self._client.ping())
        except Exception:
            return False

    def close(self) -> None:
        close_fn = getattr(self._client, "close", None)
        if callable(close_fn):
            close_fn()


def build_rate_limiter_status(env: str, redis_url: str | None) -> dict[str, object]:
    """Return honest rate-limiter backend status without exposing credentials."""
    is_prod = env.strip().lower() not in _DEV_ENVIRONMENTS
    configured = bool(redis_url and redis_url.strip())
    if is_prod and not configured:
        return {
            "backend": "unavailable",
            "production_ready": False,
            "fail_closed": True,
            "reason": "REDIS_URL is required for distributed rate limiting in non-development environments.",
        }
    return {
        "backend": "redis" if configured else "in_memory_dev",
        "production_ready": configured,
        "fail_closed": is_prod,
    }


def build_rate_limiter(
    *,
    env: str | None = None,
    redis_url: str | None = None,
    redis_client: Any = None,
) -> RateLimiterProtocol:
    """Create the appropriate rate limiter enforcing fail-closed production rules."""
    active_env = (env if env is not None else os.getenv("PRIVACYGUARD_ENV", "development")).strip().lower() or "development"
    is_prod = active_env not in _DEV_ENVIRONMENTS
    if redis_client is not None:
        return RedisRateLimiter(redis_client)

    raw_url = (redis_url if redis_url is not None else os.getenv("REDIS_URL", "")).strip()
    if raw_url:
        if not raw_url.startswith(("redis://", "rediss://", "unix://")):
            raise RuntimeError("Invalid REDIS_URL scheme: expected redis://, rediss://, or unix://.")
        import redis  # type: ignore[import-not-found]

        client = redis.Redis.from_url(
            raw_url,
            socket_connect_timeout=2,
            socket_timeout=2,
            decode_responses=True,
        )
        return RedisRateLimiter(client)

    if is_prod:
        raise RuntimeError(
            "REDIS_URL must be configured for distributed rate limiting in non-development environments."
        )
    return InMemoryRateLimiter()
