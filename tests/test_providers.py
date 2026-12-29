"""Unit tests for async LLM providers (OpenAI-compat, Anthropic, Gemini) with respx."""

from __future__ import annotations

import json
import ssl
from typing import Any

import httpx
import pytest
import respx
from pydantic import SecretStr

from vex_triage.config import ProviderName, TriageSettings
from vex_triage.providers import (
    AnthropicProvider,
    GeminiProvider,
    OpenAICompatProvider,
    ProviderAuthError,
    ProviderConfigError,
    ProviderRateLimitError,
    ProviderResponseError,
    create_provider,
)


def _extract_ssl_verify_mode(client: httpx.AsyncClient) -> ssl.VerifyMode:
    """Inspect the underlying httpx transport pool SSLContext verify_mode."""
    transport: Any = client._transport
    pool: Any = transport._pool
    ssl_ctx: ssl.SSLContext = pool._ssl_context
    return ssl_ctx.verify_mode


def test_provider_factory_dispatches_all_supported_backends() -> None:
    openai_provider = create_provider(
        TriageSettings(
            _env_file=None,
            llm_provider=ProviderName.OPENAI_COMPAT,
            llm_model="gpt-4o-mini",
        )
    )
    anthropic_provider = create_provider(
        TriageSettings(
            _env_file=None,
            llm_provider=ProviderName.ANTHROPIC,
            llm_api_key=SecretStr("sk-ant-test"),
            llm_model="claude-sonnet-4-20250514",
        )
    )
    gemini_provider = create_provider(
        TriageSettings(
            _env_file=None,
            llm_provider=ProviderName.GEMINI,
            llm_api_key=SecretStr("gem-test"),
            llm_model="gemini-2.5-flash",
        )
    )

    assert isinstance(openai_provider, OpenAICompatProvider)
    assert isinstance(anthropic_provider, AnthropicProvider)
    assert isinstance(gemini_provider, GeminiProvider)


def test_provider_init_rejects_missing_model_or_required_api_key() -> None:
    with pytest.raises(ProviderConfigError, match="LLM_MODEL"):
        create_provider(
            TriageSettings(_env_file=None, llm_provider=ProviderName.OPENAI_COMPAT, llm_model="")
        )

    with pytest.raises(ProviderConfigError, match="LLM_API_KEY"):
        create_provider(
            TriageSettings(
                _env_file=None,
                llm_provider=ProviderName.ANTHROPIC,
                llm_model="claude-sonnet-4-20250514",
            )
        )

    with pytest.raises(ProviderConfigError, match="LLM_API_KEY"):
        create_provider(
            TriageSettings(
                _env_file=None,
                llm_provider=ProviderName.GEMINI,
                llm_model="gemini-2.5-flash",
            )
        )


def test_provider_init_defense_in_depth_url_scheme_validation() -> None:
    settings = TriageSettings(
        _env_file=None,
        llm_provider=ProviderName.OPENAI_COMPAT,
        llm_model="gpt-4o-mini",
    )
    # Force an invalid scheme directly bypassing initial settings creation
    object.__setattr__(settings, "llm_base_url", "ftp://malicious.example.com")
    with pytest.raises(ProviderConfigError, match="scheme"):
        OpenAICompatProvider(settings)


async def test_tls_verification_default_and_async_context_lifecycle() -> None:
    settings = TriageSettings(
        _env_file=None,
        llm_provider=ProviderName.OPENAI_COMPAT,
        llm_model="gpt-4o-mini",
    )
    provider = OpenAICompatProvider(settings)
    assert provider.verify_tls is True
    assert provider.is_open is False

    async with provider as active:
        assert active.is_open is True
        assert active._client is not None
        assert _extract_ssl_verify_mode(active._client) == ssl.CERT_REQUIRED

    assert provider.is_open is False


@respx.mock
async def test_openai_compat_success_and_structured_json_hints() -> None:
    secret = "sk-openai-secret-redaction-check"
    settings = TriageSettings(
        _env_file=None,
        llm_provider=ProviderName.OPENAI_COMPAT,
        llm_api_key=SecretStr(secret),
        llm_model="gpt-4o-mini",
    )
    route = respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "chatcmpl-123",
                "model": "gpt-4o-mini-2026",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": (
                                '{"state":"not_affected","justification":"code_not_reachable"}'
                            ),
                        },
                    }
                ],
                "usage": {"prompt_tokens": 120, "completion_tokens": 35},
            },
        )
    )

    async with OpenAICompatProvider(settings) as provider:
        resp = await provider.generate(
            system_prompt="You are a VEX security analyst.",
            user_prompt="Analyze finding CVE-2026-1001.",
            json_mode=True,
        )

    assert route.called
    sent_req = route.calls.last.request
    assert sent_req.headers["Authorization"] == f"Bearer {secret}"
    sent_body = json.loads(sent_req.content.decode("utf-8"))
    assert sent_body["response_format"] == {"type": "json_object"}
    assert resp.provider == ProviderName.OPENAI_COMPAT
    assert resp.model == "gpt-4o-mini-2026"
    assert resp.input_tokens == 120
    assert resp.output_tokens == 35
    assert resp.parse_json() == {
        "state": "not_affected",
        "justification": "code_not_reachable",
    }


@respx.mock
async def test_openai_compat_local_ollama_without_api_key_omits_auth_header() -> None:
    settings = TriageSettings(
        _env_file=None,
        llm_provider=ProviderName.OPENAI_COMPAT,
        llm_base_url="http://localhost:11434/v1",
        llm_api_key=None,
        llm_model="llama3.3:70b",
    )
    schema = {
        "type": "object",
        "properties": {"state": {"type": "string"}},
        "required": ["state"],
    }
    route = respx.post("http://localhost:11434/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '```json\n{"state": "exploitable"}\n```'}}],
            },
        )
    )

    async with OpenAICompatProvider(settings) as provider:
        resp = await provider.generate(
            system_prompt="Triage finding.",
            user_prompt="Details here.",
            json_mode=True,
            json_schema=schema,
        )

    sent_req = route.calls.last.request
    assert "Authorization" not in sent_req.headers
    sent_body = json.loads(sent_req.content.decode("utf-8"))
    assert sent_body["response_format"]["type"] == "json_schema"
    assert sent_body["response_format"]["json_schema"]["schema"] == schema
    assert resp.parse_json() == {"state": "exploitable"}


@respx.mock
async def test_anthropic_success_and_json_schema_tool_output() -> None:
    secret = "sk-ant-secret-key-xyz987"
    settings = TriageSettings(
        _env_file=None,
        llm_provider=ProviderName.ANTHROPIC,
        llm_api_key=SecretStr(secret),
        llm_model="claude-sonnet-4-20250514",
    )
    schema = {
        "type": "object",
        "properties": {"state": {"type": "string"}, "confidence": {"type": "number"}},
        "required": ["state", "confidence"],
    }
    route = respx.post("https://api.anthropic.com/v1/messages").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "msg_01",
                "model": "claude-sonnet-4-20250514",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_01",
                        "name": "vex_triage_result",
                        "input": {"state": "false_positive", "confidence": 0.91},
                    }
                ],
                "usage": {"input_tokens": 210, "output_tokens": 48},
            },
        )
    )

    async with AnthropicProvider(settings) as provider:
        resp = await provider.generate(
            system_prompt="Analyze exploitability.",
            user_prompt="HTTP trace payload.",
            json_mode=True,
            json_schema=schema,
        )

    sent_req = route.calls.last.request
    assert sent_req.headers["x-api-key"] == secret
    assert sent_req.headers["anthropic-version"] == "2023-06-01"
    sent_body = json.loads(sent_req.content.decode("utf-8"))
    assert sent_body["tool_choice"] == {"type": "tool", "name": "vex_triage_result"}
    assert resp.provider == ProviderName.ANTHROPIC
    assert resp.input_tokens == 210
    assert resp.output_tokens == 48
    assert resp.parse_json() == {"state": "false_positive", "confidence": 0.91}


@respx.mock
async def test_gemini_success_keeps_api_key_in_header_and_sets_json_mime() -> None:
    secret = "AIzaSy-gemini-secret-never-in-url"
    settings = TriageSettings(
        _env_file=None,
        llm_provider=ProviderName.GEMINI,
        llm_api_key=SecretStr(secret),
        llm_model="models/gemini-2.5-flash",
    )
    route = respx.post(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
    ).mock(
        return_value=httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "role": "model",
                            "parts": [{"text": '{"state":"resolved","confidence":0.99}'}],
                        }
                    }
                ],
                "usageMetadata": {"promptTokenCount": 95, "candidatesTokenCount": 22},
                "modelVersion": "gemini-2.5-flash-001",
            },
        )
    )

    async with GeminiProvider(settings) as provider:
        resp = await provider.generate(
            system_prompt="Return VEX JSON.",
            user_prompt="Package already patched.",
            json_mode=True,
        )

    sent_req = route.calls.last.request
    assert sent_req.headers["x-goog-api-key"] == secret
    assert secret not in str(sent_req.url)
    assert sent_req.url.query == b""

    sent_body = json.loads(sent_req.content.decode("utf-8"))
    assert sent_body["generationConfig"]["responseMimeType"] == "application/json"
    assert resp.provider == ProviderName.GEMINI
    assert resp.model == "gemini-2.5-flash-001"
    assert resp.input_tokens == 95
    assert resp.output_tokens == 22
    assert resp.parse_json() == {"state": "resolved", "confidence": 0.99}


@respx.mock
@pytest.mark.parametrize(
    ("provider_name", "model", "endpoint", "status_code"),
    [
        (
            ProviderName.OPENAI_COMPAT,
            "gpt-4o-mini",
            "https://api.openai.com/v1/chat/completions",
            401,
        ),
        (
            ProviderName.ANTHROPIC,
            "claude-sonnet-4-20250514",
            "https://api.anthropic.com/v1/messages",
            401,
        ),
        (
            ProviderName.GEMINI,
            "gemini-2.5-flash",
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
            403,
        ),
    ],
)
async def test_auth_errors_raise_provider_auth_error_without_leaking_key(
    provider_name: ProviderName,
    model: str,
    endpoint: str,
    status_code: int,
) -> None:
    secret = "super-secret-api-key-do-not-leak"
    respx.post(endpoint).mock(
        return_value=httpx.Response(status_code, json={"error": "invalid_api_key"})
    )
    settings = TriageSettings(
        _env_file=None,
        llm_provider=provider_name,
        llm_api_key=SecretStr(secret),
        llm_model=model,
    )

    async with create_provider(settings) as provider:
        with pytest.raises(ProviderAuthError) as exc_info:
            await provider.generate(system_prompt="sys", user_prompt="usr")

    assert exc_info.value.status_code == status_code
    assert secret not in str(exc_info.value)


@respx.mock
@pytest.mark.parametrize(
    ("provider_name", "model", "endpoint", "retry_header", "expected_retry"),
    [
        (
            ProviderName.OPENAI_COMPAT,
            "gpt-4o-mini",
            "https://api.openai.com/v1/chat/completions",
            "30",
            30.0,
        ),
        (
            ProviderName.ANTHROPIC,
            "claude-sonnet-4-20250514",
            "https://api.anthropic.com/v1/messages",
            "12.5",
            12.5,
        ),
        (
            ProviderName.GEMINI,
            "gemini-2.5-flash",
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
            None,
            None,
        ),
    ],
)
async def test_rate_limit_errors_preserve_retry_after(
    provider_name: ProviderName,
    model: str,
    endpoint: str,
    retry_header: str | None,
    expected_retry: float | None,
) -> None:
    headers = {"Retry-After": retry_header} if retry_header is not None else {}
    respx.post(endpoint).mock(
        return_value=httpx.Response(429, headers=headers, json={"error": "rate_limited"})
    )
    settings = TriageSettings(
        _env_file=None,
        llm_provider=provider_name,
        llm_api_key=SecretStr("sk-rate-test"),
        llm_model=model,
    )

    async with create_provider(settings) as provider:
        with pytest.raises(ProviderRateLimitError) as exc_info:
            await provider.generate(system_prompt="sys", user_prompt="usr")

    assert exc_info.value.status_code == 429
    assert exc_info.value.retry_after == expected_retry


@respx.mock
async def test_upstream_server_and_malformed_payload_errors() -> None:
    endpoint = "https://api.openai.com/v1/chat/completions"
    settings = TriageSettings(
        _env_file=None,
        llm_provider=ProviderName.OPENAI_COMPAT,
        llm_api_key=SecretStr("sk-test"),
        llm_model="gpt-4o-mini",
    )

    respx.post(endpoint).mock(return_value=httpx.Response(502, text="Bad Gateway"))
    async with OpenAICompatProvider(settings) as provider:
        with pytest.raises(ProviderResponseError) as exc_502:
            await provider.generate(system_prompt="sys", user_prompt="usr")
    assert exc_502.value.status_code == 502

    respx.post(endpoint).mock(return_value=httpx.Response(200, json={"choices": []}))
    async with OpenAICompatProvider(settings) as provider:
        with pytest.raises(ProviderResponseError, match="choices"):
            await provider.generate(system_prompt="sys", user_prompt="usr")
