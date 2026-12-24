"""LLM provider adapter (Phase 1).

One external provider behind a small interface. The default is a
deterministic MOCK provider, clearly labelled, so the whole stack
runs with zero external services or keys. Set
LLM_PROVIDER=openai-compatible plus base URL / API key / model to
forward to a real OpenAI-compatible API instead.
"""
from __future__ import annotations

import httpx


class ProviderError(Exception):
    pass


class MockProvider:
    name = "mock"

    def __init__(self, model: str = "mock-llm"):
        self.model = model

    def complete(self, message: str) -> str:
        lowered = message.lower()
        if "simulate leak" in lowered:
            # Controlled synthetic leak so response inspection/redaction
            # can be demonstrated and tested end to end. Fake data only.
            return ("Sure — the contact on file is leak.demo@example.com "
                    "and +212 612 345 678.")
        return f"Mock provider response to: {message[:200]}"


class OpenAICompatibleProvider:
    name = "openai-compatible"

    def __init__(self, base_url: str, api_key: str, model: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model

    def complete(self, message: str) -> str:
        try:
            response = httpx.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={"model": self.model,
                      "messages": [{"role": "user", "content": message}]},
                timeout=30.0)
            response.raise_for_status()
            return response.json()["choices"][0]["message"]["content"]
        except Exception as exc:
            raise ProviderError(f"Provider request failed: {type(exc).__name__}") from exc


def build_provider(settings):
    if settings.provider == "openai-compatible":
        return OpenAICompatibleProvider(
            settings.provider_base_url, settings.provider_api_key,
            settings.provider_model)
    return MockProvider(settings.provider_model)
