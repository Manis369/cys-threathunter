"""
Unified async LLM client layer with automatic provider fallback.

Design goals:
  * A single call site (`LLMRouter.generate_json`) that the rest of the
    codebase uses -- callers never talk to the Anthropic or OpenAI SDKs
    directly.
  * Per-call retries (transient errors, rate limits) via `tenacity`.
  * If the *primary* provider fails after its retries are exhausted, the
    router automatically falls back to the *secondary* provider before
    giving up. This is what keeps the pipeline alive if one vendor has an
    outage, a model gets deprecated, or a key runs out of quota mid-scan.
  * Structured (JSON) output with defensive parsing, since LLMs sometimes
    wrap JSON in prose or markdown fences despite instructions.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Optional

from tenacity import (
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential_jitter,
)

logger = logging.getLogger("codesentinel.llm")


def _is_retryable(exc: BaseException) -> bool:
    """Only retry on genuinely transient failures (rate limits, 5xx,
    connection/timeout issues). Auth errors, bad requests, and programming
    errors fail fast so the router can move on to the fallback provider
    (or surface the real problem) instead of burning through retries."""
    status = getattr(exc, "status_code", None)
    if status is not None:
        return status == 429 or status >= 500
    name = type(exc).__name__
    return any(keyword in name for keyword in ("Timeout", "Connection", "RateLimit", "InternalServer"))


class LLMError(Exception):
    """Raised when a single provider call ultimately fails."""


class LLMAllProvidersFailedError(Exception):
    """Raised when every configured provider failed for a given request."""


class LLMJSONParseError(LLMError):
    """Raised when a provider responded but no valid JSON could be extracted."""


@dataclass
class LLMResponse:
    provider: str
    model: str
    text: str


def _extract_json(text: str) -> Optional[dict]:
    """Best-effort extraction of a JSON object from an LLM response, even
    if the model wrapped it in markdown fences or added stray prose."""
    text = text.strip()
    if not text:
        return None

    # 1. Try straight parsing first.
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # 2. Try a ```json ... ``` or ``` ... ``` fenced block.
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence_match:
        try:
            return json.loads(fence_match.group(1))
        except json.JSONDecodeError:
            pass

    # 3. Fall back to the first '{' .. last '}' slice in the text.
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end != -1 and end > start:
        candidate = text[start : end + 1]
        try:
            return json.loads(candidate)
        except json.JSONDecodeError:
            pass

    return None


class BaseLLMClient:
    name: str = "base"
    model: str = ""

    async def _raw_generate(self, system: str, user: str, *, max_tokens: int, temperature: float) -> str:
        raise NotImplementedError

    async def generate(self, system: str, user: str, *, max_tokens: int = 3000, temperature: float = 0.1) -> LLMResponse:
        text = await self._raw_generate(system, user, max_tokens=max_tokens, temperature=temperature)
        return LLMResponse(provider=self.name, model=self.model, text=text)


class AnthropicClient(BaseLLMClient):
    name = "anthropic"

    def __init__(self, api_key: str, model: str, max_retries: int = 3):
        from anthropic import AsyncAnthropic  # imported lazily so the package is optional

        self._client = AsyncAnthropic(api_key=api_key)
        self.model = model
        self._max_retries = max_retries

    async def _raw_generate(self, system: str, user: str, *, max_tokens: int, temperature: float) -> str:
        @retry(
            reraise=True,
            stop=stop_after_attempt(self._max_retries),
            wait=wait_exponential_jitter(initial=1, max=20),
            retry=retry_if_exception(_is_retryable),
        )
        async def _call():
            try:
                # `temperature` is passed via extra_body rather than as a
                # top-level kwarg because the Anthropic SDK's public
                # signature for this parameter has changed across major
                # versions; extra_body is merged into the request body in
                # every SDK version we support, so this stays forward- and
                # backward-compatible without pinning an exact SDK release.
                resp = await self._client.messages.create(
                    model=self.model,
                    max_tokens=max_tokens,
                    system=system,
                    messages=[{"role": "user", "content": user}],
                    extra_body={"temperature": temperature},
                )
            except Exception as exc:  # noqa: BLE001 - deliberately broad, re-raised for tenacity/router
                logger.warning("Anthropic call failed (%s): %s", type(exc).__name__, exc)
                raise
            return "".join(block.text for block in resp.content if getattr(block, "type", None) == "text")

        return await _call()


class OpenAIClient(BaseLLMClient):
    name = "openai"

    def __init__(self, api_key: str, model: str, max_retries: int = 3):
        from openai import AsyncOpenAI  # imported lazily so the package is optional

        self._client = AsyncOpenAI(api_key=api_key)
        self.model = model
        self._max_retries = max_retries

    async def _raw_generate(self, system: str, user: str, *, max_tokens: int, temperature: float) -> str:
        @retry(
            reraise=True,
            stop=stop_after_attempt(self._max_retries),
            wait=wait_exponential_jitter(initial=1, max=20),
            retry=retry_if_exception(_is_retryable),
        )
        async def _call():
            try:
                resp = await self._client.chat.completions.create(
                    model=self.model,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    response_format={"type": "json_object"},
                    messages=[
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("OpenAI call failed (%s): %s", type(exc).__name__, exc)
                raise
            return resp.choices[0].message.content or ""

        return await _call()


class LLMRouter:
    """Holds every configured provider (in priority order) and drives the
    generate -> parse -> [fallback on failure] flow used everywhere else
    in the pipeline."""

    def __init__(self, clients: list[BaseLLMClient]):
        if not clients:
            raise ValueError("LLMRouter requires at least one configured LLM client.")
        self.clients = clients
        self.fallback_events = 0

    def has_multiple_providers(self) -> bool:
        return len(self.clients) > 1

    def client_names(self) -> list[str]:
        return [c.name for c in self.clients]

    def other_than(self, provider_name: Optional[str]) -> BaseLLMClient:
        """Return a client different from `provider_name`, for independent
        judging. Falls back to the same/only client if just one provider
        is configured (judging still happens, just not cross-vendor)."""
        others = [c for c in self.clients if c.name != provider_name]
        return others[0] if others else self.clients[0]

    async def generate_json(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int = 3000,
        temperature: float = 0.1,
        preferred_provider: Optional[str] = None,
    ) -> tuple[dict, LLMResponse]:
        """Try providers in order (preferred first if given) until one
        returns parseable JSON. Raises LLMAllProvidersFailedError only if
        every provider fails."""
        ordered = self.clients
        if preferred_provider:
            ordered = sorted(self.clients, key=lambda c: 0 if c.name == preferred_provider else 1)

        errors: list[str] = []
        for i, client in enumerate(ordered):
            try:
                resp = await client.generate(system, user, max_tokens=max_tokens, temperature=temperature)
            except Exception as exc:  # noqa: BLE001 - move on to fallback provider
                errors.append(f"{client.name}: {exc}")
                if i > 0 or len(ordered) > 1:
                    self.fallback_events += 1 if i == 0 else 0
                continue

            parsed = _extract_json(resp.text)
            if parsed is not None:
                if i > 0:
                    logger.info("Fell back to provider '%s' after prior provider(s) failed.", client.name)
                return parsed, resp

            errors.append(f"{client.name}: response was not valid JSON")

        raise LLMAllProvidersFailedError("; ".join(errors) or "no providers configured")


def build_router(settings) -> LLMRouter:
    """Build an LLMRouter from application Settings, ordering clients so
    the configured primary provider is tried first."""
    clients: dict[str, BaseLLMClient] = {}

    if settings.anthropic_api_key:
        clients["anthropic"] = AnthropicClient(
            api_key=settings.anthropic_api_key,
            model=settings.anthropic_model,
            max_retries=settings.llm_max_retries,
        )
    if settings.openai_api_key:
        clients["openai"] = OpenAIClient(
            api_key=settings.openai_api_key,
            model=settings.openai_model,
            max_retries=settings.llm_max_retries,
        )

    if not clients:
        raise LLMError(
            "No LLM provider configured. Set ANTHROPIC_API_KEY and/or OPENAI_API_KEY in your .env file."
        )

    ordered_names = [settings.primary_provider] + [n for n in clients if n != settings.primary_provider]
    ordered_clients = [clients[n] for n in ordered_names if n in clients]
    return LLMRouter(ordered_clients)
