"""OpenAI-compatible Chat Completions async client (OpenAI, OpenRouter, Ollama, vLLM, Groq)."""

from __future__ import annotations

from typing import Any, ClassVar

from vex_triage.config import ProviderName
from vex_triage.providers.base import BaseLLMProvider, LLMResponse, ProviderResponseError


class OpenAICompatProvider(BaseLLMProvider):
    """Async client for any OpenAI-compatible `/chat/completions` endpoint."""

    provider_name: ClassVar[ProviderName] = ProviderName.OPENAI_COMPAT
    requires_api_key: ClassVar[bool] = False

    def _endpoint_url(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    def _build_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.settings.llm_api_key is not None:
            headers["Authorization"] = f"Bearer {self.settings.llm_api_key.get_secret_value()}"
        return headers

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
        payload: dict[str, Any] = {
            "model": self.settings.llm_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }

        if json_mode:
            if json_schema is not None:
                payload["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "vex_triage_result",
                        "strict": True,
                        "schema": json_schema,
                    },
                }
            else:
                payload["response_format"] = {"type": "json_object"}

        data = await self._post_json(
            self._endpoint_url(),
            headers=self._build_headers(),
            payload=payload,
        )

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            msg = "OpenAI-compatible response is missing a non-empty 'choices' array."
            raise ProviderResponseError(msg)

        first_choice = choices[0]
        if not isinstance(first_choice, dict):
            msg = "OpenAI-compatible response 'choices[0]' is not an object."
            raise ProviderResponseError(msg)

        message = first_choice.get("message")
        if not isinstance(message, dict):
            msg = "OpenAI-compatible response choice is missing 'message' object."
            raise ProviderResponseError(msg)

        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            msg = "OpenAI-compatible response returned empty message content."
            raise ProviderResponseError(msg)

        usage = data.get("usage")
        input_tokens: int | None = None
        output_tokens: int | None = None
        if isinstance(usage, dict):
            prompt_tok = usage.get("prompt_tokens")
            completion_tok = usage.get("completion_tokens")
            if isinstance(prompt_tok, int):
                input_tokens = prompt_tok
            if isinstance(completion_tok, int):
                output_tokens = completion_tok

        reported_model = data.get("model")
        model_name = (
            reported_model
            if isinstance(reported_model, str) and reported_model.strip()
            else self.settings.llm_model
        )

        return LLMResponse(
            content=content,
            model=model_name,
            provider=self.provider_name,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            raw_response=data,
        )
