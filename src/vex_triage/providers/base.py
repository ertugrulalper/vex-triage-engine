"""Abstract LLM provider contract, response envelope, and error hierarchy."""

from __future__ import annotations

import json
import math
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from types import TracebackType
from typing import Any, ClassVar, Self

import httpx
from pydantic import BaseModel, ConfigDict, Field

from vex_triage.config import ProviderName, TriageSettings, validate_http_base_url


class LLMError(Exception):
    """Base exception for all LLM provider failures."""


class ProviderConfigError(LLMError):
    """Raised when provider settings are missing or invalid."""


class ProviderAuthError(LLMError):
    """Raised on HTTP 401 or 403 authentication/authorization failures."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ProviderRateLimitError(LLMError):
    """Raised on HTTP 429 rate-limit responses, preserving Retry-After hints."""

    def __init__(
        self,
        message: str,
        *,
        retry_after: float | None = None,
        status_code: int = 429,
    ) -> None:
        super().__init__(message)
        self.retry_after = retry_after
        self.status_code = status_code


class ProviderResponseError(LLMError):
    """Raised on upstream HTTP errors, transport failures, or malformed LLM payloads."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def parse_retry_after(header_value: str | None) -> float | None:
    """Parse an HTTP Retry-After header (seconds or RFC 7231 HTTP-date) into seconds."""
    if header_value is None:
        return None

    cleaned = header_value.strip()
    if not cleaned:
        return None

    try:
        seconds = float(cleaned)
    except ValueError:
        pass
    else:
        if math.isfinite(seconds) and seconds >= 0.0:
            return seconds
        return None

    try:
        target_dt = parsedate_to_datetime(cleaned)
    except (TypeError, ValueError):
        return None

    if target_dt.tzinfo is None:
        target_dt = target_dt.replace(tzinfo=UTC)
    delta = (target_dt.astimezone(UTC) - datetime.now(UTC)).total_seconds()
    return max(0.0, delta)


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Extract and parse a JSON object from an LLM completion string."""
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        msg = f"LLM output is not valid JSON: {exc.msg}"
        raise ProviderResponseError(msg) from None

    if not isinstance(parsed, dict):
        msg = f"Expected a JSON object from LLM, got {type(parsed).__name__}."
        raise ProviderResponseError(msg)

    return parsed


class LLMResponse(BaseModel):
    """Normalized completion payload returned by any LLM provider backend."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    content: str = Field(..., description="Raw completion content returned by the model.")
    model: str = Field(..., description="Model identifier reported or targeted.")
    provider: ProviderName = Field(..., description="Provider backend that fulfilled the call.")
    input_tokens: int | None = Field(default=None, description="Prompt token count if reported.")
    output_tokens: int | None = Field(
        default=None,
        description="Completion token count if reported.",
    )
    raw_response: dict[str, Any] = Field(
        default_factory=dict,
        repr=False,
        description="Parsed raw JSON response envelope from the upstream API.",
    )

    def parse_json(self) -> dict[str, Any]:
        """Parse the response content as a JSON object."""
        return extract_json_object(self.content)


class BaseLLMProvider(ABC):
    """Abstract async HTTP client wrapper with strict TLS defaults and safe error mapping."""

    provider_name: ClassVar[ProviderName]
    requires_api_key: ClassVar[bool] = False

    def __init__(self, settings: TriageSettings) -> None:
        try:
            validated_url = validate_http_base_url(settings.llm_base_url)
        except ValueError as exc:
            raise ProviderConfigError(str(exc)) from exc

        if not settings.llm_model.strip():
            msg = "LLM_MODEL must be configured before initializing an LLM provider."
            raise ProviderConfigError(msg)

        if self.requires_api_key and settings.llm_api_key is None:
            msg = f"LLM_API_KEY is required for provider '{self.provider_name.value}'."
            raise ProviderConfigError(msg)

        self.settings = settings
        self.base_url = validated_url
        self._client: httpx.AsyncClient | None = None

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}("
            f"provider={self.provider_name.value!r}, "
            f"base_url={self.base_url!r}, "
            f"model={self.settings.llm_model!r}, "
            f"verify_tls={self.verify_tls!r})"
        )

    def _scrub_secret(self, text: str) -> str:
        """Scrub configured LLM_API_KEY from any upstream text before surfacing in errors."""
        if self.settings.llm_api_key is None:
            return text
        raw_secret = self.settings.llm_api_key.get_secret_value()
        if raw_secret and raw_secret in text:
            return text.replace(raw_secret, TriageSettings.REDACTED_MASK)
        return text

    @property
    def verify_tls(self) -> bool:
        """Whether strict TLS certificate verification is enforced on outbound requests."""
        return self.settings.llm_verify_tls

    @property
    def is_open(self) -> bool:
        """Return True if the underlying httpx.AsyncClient is currently open."""
        return self._client is not None and not self._client.is_closed

    def _build_client(self) -> httpx.AsyncClient:
        """Construct an httpx.AsyncClient with TLS verification, timeout, and no redirects."""
        return httpx.AsyncClient(
            verify=self.settings.llm_verify_tls,
            timeout=httpx.Timeout(self.settings.llm_timeout_seconds),
            follow_redirects=False,
        )

    async def __aenter__(self) -> Self:
        if self._client is None or self._client.is_closed:
            self._client = self._build_client()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying httpx.AsyncClient if active."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    async def _post_json(
        self,
        url: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute an HTTP POST request and translate HTTP/network errors cleanly."""
        if self._client is not None and not self._client.is_closed:
            return await self._send_with_client(
                self._client,
                url=url,
                headers=headers,
                payload=payload,
            )

        async with self._build_client() as ephemeral_client:
            return await self._send_with_client(
                ephemeral_client,
                url=url,
                headers=headers,
                payload=payload,
            )

    async def _send_with_client(
        self,
        client: httpx.AsyncClient,
        *,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        try:
            response = await client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException:
            msg = (
                f"Request to provider '{self.provider_name.value}' timed out after "
                f"{self.settings.llm_timeout_seconds}s."
            )
            raise ProviderResponseError(msg) from None
        except httpx.HTTPError as exc:
            msg = (
                f"Transport error communicating with provider '{self.provider_name.value}': "
                f"{type(exc).__name__}."
            )
            raise ProviderResponseError(msg) from None

        status_code = response.status_code
        if 300 <= status_code < 400:
            msg = (
                f"Provider '{self.provider_name.value}' returned redirect HTTP {status_code}; "
                "automatic redirects are disabled."
            )
            raise ProviderResponseError(msg, status_code=status_code)

        if status_code in {401, 403}:
            msg = (
                f"Authentication failed for provider '{self.provider_name.value}' "
                f"(HTTP {status_code}). Check LLM_API_KEY permissions."
            )
            raise ProviderAuthError(msg, status_code=status_code)

        if status_code == 429:
            retry_after = parse_retry_after(response.headers.get("Retry-After"))
            msg = f"Rate limit exceeded for provider '{self.provider_name.value}' (HTTP 429)."
            raise ProviderRateLimitError(msg, retry_after=retry_after, status_code=429)

        if status_code < 200 or status_code >= 400:
            msg = f"Provider '{self.provider_name.value}' returned HTTP {status_code}."
            raise ProviderResponseError(msg, status_code=status_code)

        try:
            parsed = response.json()
        except ValueError:
            msg = f"Provider '{self.provider_name.value}' returned a non-JSON response body."
            raise ProviderResponseError(msg, status_code=status_code) from None

        if not isinstance(parsed, dict):
            msg = (
                f"Provider '{self.provider_name.value}' returned unexpected JSON root type "
                f"{type(parsed).__name__}."
            )
            raise ProviderResponseError(msg, status_code=status_code)

        return parsed

    @abstractmethod
    async def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_mode: bool = True,
        json_schema: dict[str, Any] | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> LLMResponse:
        """Send a prompt to the provider and return a normalized LLMResponse."""
