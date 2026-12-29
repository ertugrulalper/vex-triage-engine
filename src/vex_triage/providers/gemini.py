"""Native Google Gemini generateContent async client."""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import quote

from vex_triage.config import ProviderName, TriageSettings, validate_gemini_model_id
from vex_triage.providers.base import (
    BaseLLMProvider,
    LLMResponse,
    ProviderConfigError,
    ProviderResponseError,
)


class GeminiProvider(BaseLLMProvider):
    """Async client for Google's native Gemini `generateContent` REST API."""

    provider_name: ClassVar[ProviderName] = ProviderName.GEMINI
    requires_api_key: ClassVar[bool] = True

    def __init__(self, settings: TriageSettings) -> None:
        super().__init__(settings)
        try:
            self._validated_model_id = validate_gemini_model_id(settings.llm_model)
        except ValueError as exc:
            raise ProviderConfigError(str(exc)) from exc

    def _endpoint_url(self) -> str:
        try:
            model_id = validate_gemini_model_id(self.settings.llm_model)
        except ValueError as exc:
            raise ProviderConfigError(str(exc)) from exc
        if self.base_url.endswith(":generateContent"):
            return self.base_url
        encoded_model = quote(model_id, safe="._-")
        if self.base_url.endswith("/v1beta"):
            return f"{self.base_url}/models/{encoded_model}:generateContent"
        return f"{self.base_url}/v1beta/models/{encoded_model}:generateContent"

    def _build_headers(self) -> dict[str, str]:
        if self.settings.llm_api_key is None:
            msg = "LLM_API_KEY is required for provider 'gemini'."
            raise ProviderConfigError(msg)

        # Pass API key via header rather than URL query parameters so keys never leak in URLs/logs.
        return {
            "x-goog-api-key": self.settings.llm_api_key.get_secret_value(),
            "Content-Type": "application/json",
            "Accept": "application/json",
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
        generation_config: dict[str, Any] = {
            "temperature": temperature,
            "maxOutputTokens": max_tokens,
        }
        if json_mode:
            generation_config["responseMimeType"] = "application/json"
            if json_schema is not None:
                generation_config["responseSchema"] = json_schema

        payload: dict[str, Any] = {
            "systemInstruction": {
                "parts": [{"text": system_prompt}],
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": user_prompt}],
                }
            ],
            "generationConfig": generation_config,
        }

        data = await self._post_json(
            self._endpoint_url(),
            headers=self._build_headers(),
            payload=payload,
        )

        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            prompt_feedback = data.get("promptFeedback")
            if isinstance(prompt_feedback, dict) and prompt_feedback.get("blockReason"):
                reason = self._scrub_secret(str(prompt_feedback["blockReason"]))[:64]
                msg = f"Gemini blocked the request (blockReason={reason})."
                raise ProviderResponseError(msg)
            msg = "Gemini response is missing a non-empty 'candidates' array."
            raise ProviderResponseError(msg)

        first_candidate = candidates[0]
        if not isinstance(first_candidate, dict):
            msg = "Gemini response 'candidates[0]' is not an object."
            raise ProviderResponseError(msg)

        content_obj = first_candidate.get("content")
        if not isinstance(content_obj, dict):
            finish_reason = self._scrub_secret(str(first_candidate.get("finishReason", "UNKNOWN")))[
                :64
            ]
            msg = f"Gemini candidate is missing 'content' (finishReason={finish_reason})."
            raise ProviderResponseError(msg)

        parts = content_obj.get("parts")
        if not isinstance(parts, list) or not parts:
            msg = "Gemini candidate content is missing 'parts'."
            raise ProviderResponseError(msg)

        text_segments: list[str] = []
        for part in parts:
            if isinstance(part, dict):
                text_val = part.get("text")
                if isinstance(text_val, str) and text_val.strip():
                    text_segments.append(text_val)

        if not text_segments:
            msg = "Gemini candidate parts contained no text output."
            raise ProviderResponseError(msg)

        usage_metadata = data.get("usageMetadata")
        input_tokens: int | None = None
        output_tokens: int | None = None
        if isinstance(usage_metadata, dict):
            prompt_tok = usage_metadata.get("promptTokenCount")
            cand_tok = usage_metadata.get("candidatesTokenCount")
            if isinstance(prompt_tok, int):
                input_tokens = prompt_tok
            if isinstance(cand_tok, int):
                output_tokens = cand_tok

        reported_model = data.get("modelVersion")
        model_name = (
            reported_model
            if isinstance(reported_model, str) and reported_model.strip()
            else self.settings.llm_model
        )

        return LLMResponse(
            content="\n".join(text_segments),
            model=model_name,
            provider=self.provider_name,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            raw_response=data,
        )
