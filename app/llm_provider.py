"""Provider-independent LLM interface with Mock and Groq implementations."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.answer_generator import MockAnswerModel


DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 2


class LLMProviderError(Exception):
    """Base error for LLM provider failures."""

    error_code: str = "PROVIDER_ERROR"
    retryable: bool = False


class ProviderConfigError(LLMProviderError):
    error_code = "PROVIDER_CONFIG_ERROR"


class ProviderAuthError(LLMProviderError):
    error_code = "PROVIDER_AUTH_ERROR"


class ProviderRateLimitError(LLMProviderError):
    error_code = "PROVIDER_RATE_LIMIT"
    retryable = True


class ProviderTimeoutError(LLMProviderError):
    error_code = "PROVIDER_TIMEOUT"
    retryable = True


class ProviderNetworkError(LLMProviderError):
    error_code = "PROVIDER_NETWORK_ERROR"
    retryable = True


class ProviderInvalidResponseError(LLMProviderError):
    error_code = "PROVIDER_INVALID_RESPONSE"


@dataclass
class LLMResponse:
    content: str
    provider: str
    model: str
    mode: str  # "simulated" | "real"
    latency_ms: int = 0
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    tool_calls: list[dict[str, Any]] = field(default_factory=list)


class LLMProvider(Protocol):
    provider_name: str
    model_name: str
    mode: str

    def generate(self, messages: list[dict[str, str]]) -> str:
        """Backward-compatible text generation interface for app/answer_generator.py."""
        ...

    def complete(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        """Structured completion returning content, token usage, latency, and optional tool calls."""
        ...


class MockLLMProvider:
    """Offline deterministic provider wrapping MockAnswerModel."""

    provider_name = "mock"
    mode = "simulated"

    def __init__(self, model_name: str = "mock-safe-v1", response: str | None = None):
        self.model_name = model_name
        self._inner = MockAnswerModel(response=response)

    def generate(self, messages: list[dict[str, str]]) -> str:
        return self.complete(messages).content

    def complete(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        del tools  # Mock provider does not emit tool calls.
        started = time.perf_counter()
        text = self._inner.generate(messages)
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))
        return LLMResponse(
            content=text,
            provider=self.provider_name,
            model=self.model_name,
            mode=self.mode,
            latency_ms=latency_ms,
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
        )


def _classify_groq_exception(exc: Exception) -> LLMProviderError:
    name = type(exc).__name__.lower()
    msg = str(exc)
    lowered = msg.lower()
    if "authentication" in name or "401" in lowered or "invalid api key" in lowered:
        return ProviderAuthError("Groq authentication failed.")
    if "ratelimit" in name or "429" in lowered or "rate limit" in lowered:
        return ProviderRateLimitError("Groq rate limit exceeded.")
    if "timeout" in name or "timed out" in lowered:
        return ProviderTimeoutError("Groq request timed out.")
    if "connection" in name or "network" in lowered:
        return ProviderNetworkError("Groq network connection failed.")
    return LLMProviderError(f"Groq provider error: {type(exc).__name__}")


class GroqProvider:
    """Real Groq LLM provider using the official Groq Python SDK."""

    provider_name = "groq"
    mode = "real"

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        client: Any | None = None,
    ):
        self.model_name = (model or os.getenv("GROQ_MODEL") or DEFAULT_GROQ_MODEL).strip()
        self.timeout_seconds = float(
            timeout_seconds
            if timeout_seconds is not None
            else os.getenv("LLM_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS))
        )
        self.max_retries = max(0, min(max_retries, 3))
        resolved_key = api_key if api_key is not None else os.getenv("GROQ_API_KEY", "")

        if client is not None:
            self._client = client
            return

        if not resolved_key or not resolved_key.strip():
            raise ProviderConfigError("GROQ_API_KEY is not configured.")

        try:
            from groq import Groq  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ProviderConfigError(
                "The 'groq' package is not installed. Run: pip install groq"
            ) from exc

        self._client = Groq(api_key=resolved_key.strip(), timeout=self.timeout_seconds)

    def generate(self, messages: list[dict[str, str]]) -> str:
        return self.complete(messages).content

    def complete(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]] | None = None,
    ) -> LLMResponse:
        kwargs: dict[str, Any] = {
            "model": self.model_name,
            "messages": messages,
            "temperature": 0.0,
        }
        if tools:
            kwargs["tools"] = tools

        last_err: LLMProviderError | None = None
        for attempt in range(self.max_retries + 1):
            started = time.perf_counter()
            try:
                raw = self._client.chat.completions.create(**kwargs)
            except LLMProviderError as exc:
                last_err = exc
                if not exc.retryable or attempt >= self.max_retries:
                    raise
                time.sleep(0.1 * (attempt + 1))
                continue
            except Exception as exc:
                classified = _classify_groq_exception(exc)
                last_err = classified
                if not classified.retryable or attempt >= self.max_retries:
                    raise classified from exc
                time.sleep(0.1 * (attempt + 1))
                continue

            latency_ms = max(1, int((time.perf_counter() - started) * 1000))
            choices = getattr(raw, "choices", None)
            if not choices:
                raise ProviderInvalidResponseError("Groq returned no completion choices.")

            message = getattr(choices[0], "message", None)
            content = getattr(message, "content", None)
            if not isinstance(content, str):
                raise ProviderInvalidResponseError("Groq returned invalid message content.")

            tool_calls_out: list[dict[str, Any]] = []
            raw_tool_calls = getattr(message, "tool_calls", None) or []
            for tc in raw_tool_calls:
                fn = getattr(tc, "function", None)
                if fn is not None:
                    tool_calls_out.append(
                        {
                            "id": getattr(tc, "id", None),
                            "name": getattr(fn, "name", ""),
                            "arguments": getattr(fn, "arguments", "{}"),
                        }
                    )

            usage = getattr(raw, "usage", None)
            return LLMResponse(
                content=content,
                provider=self.provider_name,
                model=getattr(raw, "model", self.model_name) or self.model_name,
                mode=self.mode,
                latency_ms=latency_ms,
                prompt_tokens=getattr(usage, "prompt_tokens", None) if usage else None,
                completion_tokens=getattr(usage, "completion_tokens", None) if usage else None,
                total_tokens=getattr(usage, "total_tokens", None) if usage else None,
                tool_calls=tool_calls_out,
            )

        if last_err is not None:
            raise last_err
        raise LLMProviderError("Groq completion failed.")


def get_llm_config() -> dict[str, Any]:
    """Return safe, non-secret LLM provider configuration summary."""
    provider = os.getenv("LLM_PROVIDER", "mock").strip().lower() or "mock"
    model = os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip() or DEFAULT_GROQ_MODEL
    timeout = float(os.getenv("LLM_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS)))
    api_key_configured = bool(os.getenv("GROQ_API_KEY", "").strip())
    return {
        "provider": provider,
        "model": model if provider == "groq" else "mock-safe-v1",
        "timeout_seconds": timeout,
        "api_key_configured": api_key_configured,
        "mode": "real" if provider == "groq" else "simulated",
    }


def build_llm_provider() -> LLMProvider:
    """Factory that constructs the configured LLM provider."""
    provider = os.getenv("LLM_PROVIDER", "mock").strip().lower() or "mock"
    if provider == "groq":
        return GroqProvider()
    if provider == "mock":
        return MockLLMProvider()
    raise ProviderConfigError(f"Unsupported LLM_PROVIDER: {provider}")
