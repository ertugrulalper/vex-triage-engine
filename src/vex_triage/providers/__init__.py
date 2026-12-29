"""Model-agnostic LLM provider factory and public exports."""

from __future__ import annotations

from vex_triage.config import ProviderName, TriageSettings
from vex_triage.providers.anthropic import AnthropicProvider
from vex_triage.providers.base import (
    BaseLLMProvider,
    LLMError,
    LLMResponse,
    ProviderAuthError,
    ProviderConfigError,
    ProviderRateLimitError,
    ProviderResponseError,
)
from vex_triage.providers.gemini import GeminiProvider
from vex_triage.providers.openai_compat import OpenAICompatProvider

__all__ = [
    "AnthropicProvider",
    "BaseLLMProvider",
    "GeminiProvider",
    "LLMError",
    "LLMResponse",
    "OpenAICompatProvider",
    "ProviderAuthError",
    "ProviderConfigError",
    "ProviderRateLimitError",
    "ProviderResponseError",
    "create_provider",
]


def create_provider(settings: TriageSettings) -> BaseLLMProvider:
    """Instantiate the configured async LLM provider backend."""
    match settings.llm_provider:
        case ProviderName.OPENAI_COMPAT:
            return OpenAICompatProvider(settings)
        case ProviderName.ANTHROPIC:
            return AnthropicProvider(settings)
        case ProviderName.GEMINI:
            return GeminiProvider(settings)
        case _:
            msg = f"Unsupported LLM provider: {settings.llm_provider!r}"
            raise ProviderConfigError(msg)
