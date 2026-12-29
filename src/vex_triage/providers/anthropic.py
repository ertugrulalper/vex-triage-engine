"""Native Anthropic Messages API async client."""

from __future__ import annotations

import json
from typing import Any, ClassVar

from vex_triage.config import ProviderName
from vex_triage.providers.base import (
    BaseLLMProvider,
    LLMResponse,
    ProviderConfigError,
    ProviderResponseError,
)


class AnthropicProvider(BaseLLMProvider):
    """Async client for Anthropic's native `/v1/messages` API."""

    provider_name: ClassVar[ProviderName] = ProviderName.ANTHROPIC
    requires_api_key: ClassVar[bool] = True
    ANTHROPIC_VERSION: ClassVar[str] = "2023-06-01"
    _JSON_INSTRUCTION: ClassVar[str] = (
        "Respond strictly with a single valid JSON object only, "
        "with no markdown fences or extra commentary."
    )

    def _endpoint_url(self) -> str:
        if self.base_url.endswith("/v1/messages"):
            return self.base_url
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}/messages"
        return f"{self.base_url}/v1/messages"

    def _build_headers(self) -> dict[str, str]:
        if self.settings.llm_api_key is None:
            msg = "LLM_API_KEY is required for provider 'anthropic'."
            raise ProviderConfigError(msg)

        return {
            "x-api-key": self.settings.llm_api_key.get_secret_value(),
            "anthropic-version": self.ANTHROPIC_VERSION,
            "content-type": "application/json",
            "accept": "application/json",
        }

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
        effective_system = system_prompt
        if json_mode and json_schema is None and self._JSON_INSTRUCTION not in system_prompt:
            effective_system = f"{system_prompt.rstrip()}\n\n{self._JSON_INSTRUCTION}"

        payload: dict[str, Any] = {
            "model": self.settings.llm_model,
            "system": effective_system,
            "messages": [
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max_tokens,
            "temperature": temperature,
        }

        if json_mode and json_schema is not None:
            payload["tools"] = [
                {
                    "name": "vex_triage_result",
                    "description": "Emit structured JSON strictly matching the required schema.",
                    "input_schema": json_schema,
                }
            ]
            payload["tool_choice"] = {
                "type": "tool",
                "name": "vex_triage_result",
            }

        data = await self._post_json(
            self._endpoint_url(),
            headers=self._build_headers(),
            payload=payload,
        )

        content_blocks = data.get("content")
        if not isinstance(content_blocks, list) or not content_blocks:
            msg = "Anthropic response is missing a non-empty 'content' array."
            raise ProviderResponseError(msg)

        extracted_parts: list[str] = []
        for block in content_blocks:
            if not isinstance(block, dict):
                continue
            block_type = block.get("type")
            if block_type == "tool_use":
                tool_input = block.get("input")
                if isinstance(tool_input, dict):
                    extracted_parts.append(json.dumps(tool_input))
            elif block_type == "text":
                text_val = block.get("text")
                if isinstance(text_val, str) and text_val.strip():
                    extracted_parts.append(text_val)

        if not extracted_parts:
            msg = "Anthropic response did not contain usable text or structured tool output."
            raise ProviderResponseError(msg)

        usage = data.get("usage")
        input_tokens: int | None = None
        output_tokens: int | None = None
        if isinstance(usage, dict):
            in_tok = usage.get("input_tokens")
            out_tok = usage.get("output_tokens")
            if isinstance(in_tok, int):
                input_tokens = in_tok
            if isinstance(out_tok, int):
                output_tokens = out_tok

        reported_model = data.get("model")
        model_name = (
            reported_model
            if isinstance(reported_model, str) and reported_model.strip()
            else self.settings.llm_model
        )

        return LLMResponse(
            content="\n".join(extracted_parts),
            model=model_name,
            provider=self.provider_name,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            raw_response=data,
        )
