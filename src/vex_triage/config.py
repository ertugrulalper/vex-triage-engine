"""Model-agnostic configuration management powered by pydantic-settings."""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum
from typing import Any, ClassVar, Final
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ProviderName(StrEnum):
    """Supported first-class LLM provider backends."""

    OPENAI_COMPAT = "openai_compat"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"


DEFAULT_PROVIDER_BASE_URLS: Final[dict[ProviderName, str]] = {
    ProviderName.OPENAI_COMPAT: "https://api.openai.com/v1",
    ProviderName.ANTHROPIC: "https://api.anthropic.com",
    ProviderName.GEMINI: "https://generativelanguage.googleapis.com",
}

_DNS_LABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_GEMINI_MODEL_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _contains_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_valid_hostname(hostname: str) -> bool:
    """Validate that hostname is a syntactically valid IPv4/IPv6 literal or RFC 1123 DNS name."""
    if not hostname or len(hostname) > 253:
        return False

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        return True

    if hostname.startswith(".") or ".." in hostname:
        return False

    trimmed = hostname[:-1] if hostname.endswith(".") else hostname
    if not trimmed:
        return False

    labels = trimmed.split(".")
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        return False

    # Reject malformed numeric IPv4 lookalikes such as "999.999.999.999" (RFC 3696).
    return not (len(labels) > 1 and labels[-1].isdigit())


def validate_gemini_model_id(raw_model: str) -> str:
    """Validate a Gemini model identifier and strip an optional leading 'models/' prefix."""
    cleaned = raw_model.strip()
    if not cleaned:
        msg = "Gemini LLM_MODEL cannot be empty."
        raise ValueError(msg)
    if _contains_control_chars(cleaned):
        msg = "Gemini LLM_MODEL must not contain control characters."
        raise ValueError(msg)

    model_id = cleaned[len("models/") :] if cleaned.startswith("models/") else cleaned
    if ".." in model_id or not _GEMINI_MODEL_ID_RE.fullmatch(model_id):
        msg = (
            "Invalid Gemini LLM_MODEL identifier: must contain only alphanumeric characters, "
            "dots, underscores, or hyphens (with an optional single 'models/' prefix)."
        )
        raise ValueError(msg)
    return model_id


def validate_http_base_url(url: str) -> str:
    """Validate that a base URL uses http:// or https://, a valid host, and no credentials."""
    cleaned = url.strip()
    if not cleaned:
        msg = "Base URL cannot be empty."
        raise ValueError(msg)

    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch == "\\" for ch in cleaned):
        msg = "Base URL must not contain whitespace, control characters, or backslashes."
        raise ValueError(msg)

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        msg = (
            f"Invalid URL scheme '{parsed.scheme or '<missing>'}': "
            "only 'https://' and 'http://' are permitted."
        )
        raise ValueError(msg)

    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        msg = "Base URL must not contain embedded user credentials."
        raise ValueError(msg)

    if parsed.query or parsed.fragment or parsed.params:
        msg = "Base URL must not contain query parameters or URL fragments."
        raise ValueError(msg)

    try:
        port = parsed.port
    except ValueError as exc:
        msg = "Base URL contains an invalid port."
        raise ValueError(msg) from exc

    if port is not None and (port < 1 or port > 65535):
        msg = "Base URL port must be between 1 and 65535."
        raise ValueError(msg)

    if not parsed.netloc or not parsed.hostname or not _is_valid_hostname(parsed.hostname):
        msg = "Invalid base URL: a valid hostname or IP address is required."
        raise ValueError(msg)

    return cleaned.rstrip("/")


class TriageSettings(BaseSettings):
    """Application settings loaded from environment variables, .env, and CLI overrides."""

    REDACTED_MASK: ClassVar[str] = "**********"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        hide_input_in_errors=True,
    )

    llm_provider: ProviderName = Field(
        default=ProviderName.OPENAI_COMPAT,
        description="Target LLM provider backend (openai_compat, anthropic, or gemini).",
    )
    llm_api_key: SecretStr | None = Field(
        default=None,
        description="API key for the LLM provider (optional only for local endpoints like Ollama).",
    )
    llm_base_url: str = Field(
        default="",
        description="Base HTTP(S) URL for the LLM provider API.",
    )
    llm_model: str = Field(
        default="",
        description="Model identifier to invoke at triage runtime.",
    )
    llm_timeout_seconds: float = Field(
        default=60.0,
        gt=0.0,
        le=600.0,
        description="HTTP request timeout in seconds.",
    )
    llm_max_concurrency: int = Field(
        default=5,
        ge=1,
        le=50,
        description="Maximum number of concurrent LLM triage requests.",
    )
    llm_verify_tls: bool = Field(
        default=True,
        description="Enforce strict TLS certificate verification on outbound HTTP connections.",
    )

    @field_validator("llm_provider", mode="before")
    @classmethod
    def _normalize_provider(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("llm_api_key", mode="before")
    @classmethod
    def _normalize_api_key(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            if _contains_control_chars(stripped):
                msg = "LLM_API_KEY must not contain control characters."
                raise ValueError(msg)
            return stripped
        if isinstance(value, SecretStr):
            stripped = value.get_secret_value().strip()
            if not stripped:
                return None
            if _contains_control_chars(stripped):
                msg = "LLM_API_KEY must not contain control characters."
                raise ValueError(msg)
            return SecretStr(stripped)
        return value

    @field_validator("llm_model", mode="before")
    @classmethod
    def _normalize_model(cls, value: Any) -> Any:
        if value is None:
            return ""
        if isinstance(value, str):
            stripped = value.strip()
            if _contains_control_chars(stripped):
                msg = "LLM_MODEL must not contain control characters."
                raise ValueError(msg)
            return stripped
        return value

    @model_validator(mode="after")
    def _resolve_and_validate_base_url(self) -> TriageSettings:
        if not self.llm_base_url.strip():
            self.llm_base_url = DEFAULT_PROVIDER_BASE_URLS[self.llm_provider]
        else:
            self.llm_base_url = validate_http_base_url(self.llm_base_url)
        return self

    def is_local_endpoint(self) -> bool:
        """Return True when llm_base_url points to a loopback address."""
        hostname = urlparse(self.llm_base_url).hostname
        if hostname is None:
            return False
        return hostname.lower() in {"localhost", "127.0.0.1", "::1"}

    def runtime_validation_errors(self) -> list[str]:
        """Return configuration errors that block live LLM triage execution."""
        errors: list[str] = []
        if not self.llm_model:
            errors.append("LLM_MODEL is not configured (required at triage runtime).")
        elif self.llm_provider == ProviderName.GEMINI:
            try:
                validate_gemini_model_id(self.llm_model)
            except ValueError as exc:
                errors.append(str(exc))
        if (
            self.llm_provider in {ProviderName.ANTHROPIC, ProviderName.GEMINI}
            and self.llm_api_key is None
        ):
            errors.append(
                f"LLM_API_KEY is required when LLM_PROVIDER is '{self.llm_provider.value}'."
            )
        return errors

    def masked_summary(self) -> dict[str, str | int | float | bool]:
        """Return a safe configuration dictionary with secrets fully redacted."""
        return {
            "llm_provider": self.llm_provider.value,
            "llm_base_url": self.llm_base_url,
            "llm_model": self.llm_model if self.llm_model else "<not set>",
            "llm_api_key": self.REDACTED_MASK if self.llm_api_key is not None else "<not set>",
            "llm_timeout_seconds": self.llm_timeout_seconds,
            "llm_max_concurrency": self.llm_max_concurrency,
            "llm_verify_tls": self.llm_verify_tls,
        }

    def with_overrides(
        self,
        *,
        provider: ProviderName | None = None,
        api_key: SecretStr | str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        max_concurrency: int | None = None,
        verify_tls: bool | None = None,
    ) -> TriageSettings:
        """Return a validated copy of these settings with non-None CLI overrides applied."""
        target_provider = provider if provider is not None else self.llm_provider
        if base_url is not None:
            target_base_url = base_url
        elif (
            provider is not None
            and provider != self.llm_provider
            and self.llm_base_url == DEFAULT_PROVIDER_BASE_URLS[self.llm_provider]
        ):
            target_base_url = DEFAULT_PROVIDER_BASE_URLS[provider]
        else:
            target_base_url = self.llm_base_url

        return TriageSettings.model_validate(
            {
                "llm_provider": target_provider,
                "llm_api_key": api_key if api_key is not None else self.llm_api_key,
                "llm_base_url": target_base_url,
                "llm_model": model if model is not None else self.llm_model,
                "llm_timeout_seconds": (
                    timeout_seconds if timeout_seconds is not None else self.llm_timeout_seconds
                ),
                "llm_max_concurrency": (
                    max_concurrency if max_concurrency is not None else self.llm_max_concurrency
                ),
                "llm_verify_tls": verify_tls if verify_tls is not None else self.llm_verify_tls,
            }
        )


def load_settings(
    *,
    provider: ProviderName | None = None,
    api_key: SecretStr | str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    timeout_seconds: float | None = None,
    max_concurrency: int | None = None,
    verify_tls: bool | None = None,
) -> TriageSettings:
    """Load settings from environment/.env and apply any explicit CLI overrides."""
    init_kwargs: dict[str, Any] = {}
    if provider is not None:
        init_kwargs["llm_provider"] = provider
    if api_key is not None:
        init_kwargs["llm_api_key"] = api_key
    if base_url is not None:
        init_kwargs["llm_base_url"] = base_url
    if model is not None:
        init_kwargs["llm_model"] = model
    if timeout_seconds is not None:
        init_kwargs["llm_timeout_seconds"] = timeout_seconds
    if max_concurrency is not None:
        init_kwargs["llm_max_concurrency"] = max_concurrency
    if verify_tls is not None:
        init_kwargs["llm_verify_tls"] = verify_tls
    return TriageSettings(**init_kwargs)
