"""Privacy-preserving JWT/session revocation store (Redis in production, fail-closed)."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from typing import Any, Protocol

_DEV_ENVIRONMENTS = {"development", "dev", "local", "test"}


class RevocationStoreProtocol(Protocol):
    backend_name: str

    def revoke(self, token_id: str, ttl_seconds: int) -> None:
        ...

    def is_revoked(self, token_id: str) -> bool:
        ...

    def close(self) -> None:
        ...


def token_revocation_id(payload: dict[str, Any], raw_token: str) -> str:
    """Return a non-secret revocation identifier (prefers jti, falls back to SHA-256 of token)."""
    jti = payload.get("jti")
    if isinstance(jti, str) and jti.strip():
        return hashlib.sha256(f"jti:{jti.strip()}".encode("utf-8")).hexdigest()[:32]
    return hashlib.sha256(f"tok:{raw_token}".encode("utf-8")).hexdigest()[:32]


def _redis_key(token_id: str, namespace: str = "pg:revoked") -> str:
    return f"{namespace}:{token_id}"


class InMemoryRevocationStore:
    """Thread-safe in-memory revocation store for local development and tests."""

    backend_name = "in_memory_dev"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: dict[str, float] = {}

    def revoke(self, token_id: str, ttl_seconds: int) -> None:
        expires_at = time.monotonic() + max(1, int(ttl_seconds))
        with self._lock:
            self._items[token_id] = expires_at

    def is_revoked(self, token_id: str) -> bool:
        now = time.monotonic()
        with self._lock:
            exp = self._items.get(token_id)
            if exp is None:
                return False
            if now >= exp:
                self._items.pop(token_id, None)
                return False
            return True

    def close(self) -> None:
        with self._lock:
            self._items.clear()


class RedisRevocationStore:
    """Redis-backed revocation store with TTL expiry and fail-closed errors."""

    backend_name = "redis"

    def __init__(self, client: Any) -> None:
        self._client = client

    def revoke(self, token_id: str, ttl_seconds: int) -> None:
        ttl = max(1, int(ttl_seconds))
        self._client.set(_redis_key(token_id), "1", ex=ttl)

    def is_revoked(self, token_id: str) -> bool:
        return bool(self._client.exists(_redis_key(token_id)))

    def close(self) -> None:
        close_fn = getattr(self._client, "close", None)
        if callable(close_fn):
            close_fn()


def build_revocation_store(
    *,
    env: str | None = None,
    redis_url: str | None = None,
    redis_client: Any = None,
) -> RevocationStoreProtocol:
    """Construct the revocation store, refusing silent in-memory fallback in production."""
    active_env = (env if env is not None else os.getenv("PRIVACYGUARD_ENV", "development")).strip().lower() or "development"
    is_prod = active_env not in _DEV_ENVIRONMENTS
    if redis_client is not None:
        return RedisRevocationStore(redis_client)

    raw_url = (redis_url if redis_url is not None else os.getenv("REDIS_URL", "")).strip()
    if raw_url:
        if not raw_url.startswith(("redis://", "rediss://", "unix://")):
            raise RuntimeError("Invalid REDIS_URL scheme for token revocation store.")
        import redis  # type: ignore[import-not-found]

        client = redis.Redis.from_url(
            raw_url,
            socket_connect_timeout=2,
            socket_timeout=2,
            decode_responses=True,
        )
        return RedisRevocationStore(client)

    if is_prod:
        raise RuntimeError(
            "REDIS_URL must be configured for distributed token revocation in non-development environments."
        )
    return InMemoryRevocationStore()
