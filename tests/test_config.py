"""Unit tests for TriageSettings, environment loading, SecretStr redaction, and CLI checks."""

from __future__ import annotations

import json

import pytest
from pydantic import SecretStr, ValidationError
from typer.testing import CliRunner

from vex_triage import __version__
from vex_triage.cli import app
from vex_triage.config import (
    DEFAULT_PROVIDER_BASE_URLS,
    ProviderName,
    TriageSettings,
    load_settings,
)

runner = CliRunner()

_ENV_KEYS = (
    "LLM_PROVIDER",
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "LLM_TIMEOUT_SECONDS",
    "LLM_MAX_CONCURRENCY",
    "LLM_VERIFY_TLS",
)


@pytest.fixture(autouse=True)
def clean_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure tests run isolated from any host LLM_* environment variables."""
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_default_settings_enforce_strict_tls_and_zero_vendor_lock_in() -> None:
    settings = TriageSettings(_env_file=None)

    assert settings.llm_provider == ProviderName.OPENAI_COMPAT
    assert settings.llm_base_url == "https://api.openai.com/v1"
    assert settings.llm_api_key is None
    assert settings.llm_model == ""
    assert settings.llm_timeout_seconds == 60.0
    assert settings.llm_max_concurrency == 5
    assert settings.llm_verify_tls is True


@pytest.mark.parametrize(
    ("provider_raw", "expected_provider", "expected_url"),
    [
        ("openai_compat", ProviderName.OPENAI_COMPAT, "https://api.openai.com/v1"),
        ("ANTHROPIC", ProviderName.ANTHROPIC, "https://api.anthropic.com"),
        (" Gemini ", ProviderName.GEMINI, "https://generativelanguage.googleapis.com"),
    ],
)
def test_provider_specific_default_base_urls(
    provider_raw: str,
    expected_provider: ProviderName,
    expected_url: str,
) -> None:
    settings = TriageSettings(_env_file=None, llm_provider=provider_raw)  # type: ignore[arg-type]

    assert settings.llm_provider == expected_provider
    assert settings.llm_base_url == expected_url
    assert settings.llm_base_url == DEFAULT_PROVIDER_BASE_URLS[expected_provider]


def test_custom_base_url_normalization_and_local_detection() -> None:
    settings = TriageSettings(
        _env_file=None,
        llm_provider=ProviderName.OPENAI_COMPAT,
        llm_base_url="http://localhost:11434/v1/",
        llm_model="llama3.3:70b",
    )

    assert settings.llm_base_url == "http://localhost:11434/v1"
    assert settings.is_local_endpoint() is True
    assert settings.runtime_validation_errors() == []


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://api.example.com/v1",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "gopher://127.0.0.1:70",
        "api.openai.com/v1",
        "https://",
        "https://user:secret@api.example.com/v1",
    ],
)
def test_rejects_non_http_or_unsafe_base_urls(bad_url: str) -> None:
    with pytest.raises(ValidationError):
        TriageSettings(_env_file=None, llm_base_url=bad_url)


@pytest.mark.parametrize("bad_concurrency", [0, -1, 51, 100])
def test_concurrency_bounds_validation(bad_concurrency: int) -> None:
    with pytest.raises(ValidationError):
        TriageSettings(_env_file=None, llm_max_concurrency=bad_concurrency)


@pytest.mark.parametrize("valid_concurrency", [1, 5, 50])
def test_valid_concurrency_bounds(valid_concurrency: int) -> None:
    settings = TriageSettings(_env_file=None, llm_max_concurrency=valid_concurrency)
    assert settings.llm_max_concurrency == valid_concurrency


@pytest.mark.parametrize("bad_timeout", [0.0, -5.0, 601.0])
def test_timeout_bounds_validation(bad_timeout: float) -> None:
    with pytest.raises(ValidationError):
        TriageSettings(_env_file=None, llm_timeout_seconds=bad_timeout)


def test_with_overrides_switches_default_base_url_with_provider() -> None:
    base = TriageSettings(_env_file=None)
    overridden = base.with_overrides(
        provider=ProviderName.GEMINI,
        model="gemini-2.5-flash",
        api_key="gem-secret-key",
    )

    assert overridden.llm_provider == ProviderName.GEMINI
    assert overridden.llm_base_url == "https://generativelanguage.googleapis.com"
    assert overridden.llm_model == "gemini-2.5-flash"
    assert overridden.llm_api_key is not None
    assert overridden.llm_api_key.get_secret_value() == "gem-secret-key"


def test_secret_str_never_leaks_in_repr_str_dump_or_masked_summary() -> None:
    raw_secret = "sk-live-super-sensitive-credential-99887766"
    settings = TriageSettings(
        _env_file=None,
        llm_api_key=SecretStr(raw_secret),
        llm_model="gpt-4o-mini",
    )

    assert isinstance(settings.llm_api_key, SecretStr)
    assert raw_secret not in repr(settings)
    assert raw_secret not in str(settings)
    assert raw_secret not in str(settings.model_dump())
    assert "99887766" not in json.dumps(settings.masked_summary())
    assert settings.masked_summary()["llm_api_key"] == TriageSettings.REDACTED_MASK


def test_load_settings_reads_env_and_applies_cli_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("LLM_API_KEY", "sk-ant-secret-key")
    monkeypatch.setenv("LLM_MODEL", "claude-sonnet-4-20250514")

    settings = load_settings(max_concurrency=12)
    assert settings.llm_provider == ProviderName.ANTHROPIC
    assert settings.llm_base_url == "https://api.anthropic.com"
    assert settings.llm_model == "claude-sonnet-4-20250514"
    assert settings.llm_max_concurrency == 12


def test_cli_version_and_stub_commands() -> None:
    res_version = runner.invoke(app, ["version"])
    assert res_version.exit_code == 0
    assert __version__ in res_version.stdout

    res_flag = runner.invoke(app, ["--version"])
    assert res_flag.exit_code == 0
    assert __version__ in res_flag.stdout

    res_parsers = runner.invoke(app, ["parsers"])
    assert res_parsers.exit_code == 0
    assert "Trivy" in res_parsers.stdout

    res_triage = runner.invoke(app, ["triage", "--help"])
    assert res_triage.exit_code == 0
    assert "--dry-run" in res_triage.stdout
    assert "--fail-on" in res_triage.stdout


def test_cli_check_config_redacts_secrets_and_validates_readiness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_secret = "sk-cli-top-secret-token-11223344"
    monkeypatch.setenv("LLM_API_KEY", raw_secret)

    # Missing LLM_MODEL should report readiness error (exit 1) while still masking API key
    incomplete = runner.invoke(app, ["check-config"])
    assert incomplete.exit_code == 1
    assert raw_secret not in incomplete.output
    assert "11223344" not in incomplete.output
    assert "**********" in incomplete.output

    # Providing --model satisfies runtime readiness and exits 0
    ready = runner.invoke(app, ["check-config", "--model", "gpt-4o-mini"])
    assert ready.exit_code == 0
    assert raw_secret not in ready.output
    assert "**********" in ready.output
    assert "ready for triage" in ready.output
