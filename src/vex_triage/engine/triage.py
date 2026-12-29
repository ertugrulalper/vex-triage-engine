"""Resilient asynchronous VEX triage engine with concurrency bounds, retries, and dry-run."""

from __future__ import annotations

import asyncio
import math
import secrets
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Final

from vex_triage.config import TriageSettings
from vex_triage.engine.cache import TriageCache
from vex_triage.engine.prompts import (
    PROMPT_VERSION,
    build_system_prompt,
    build_user_prompt,
    get_triage_json_schema,
    parse_triage_response,
)
from vex_triage.engine.redactor import RedactedFinding, SecretRedactor
from vex_triage.models import NormalizedFinding, TriageResult, VexState
from vex_triage.providers import (
    BaseLLMProvider,
    ProviderAuthError,
    ProviderConfigError,
    ProviderRateLimitError,
    ProviderResponseError,
    create_provider,
)

DEFAULT_MAX_RETRIES: Final[int] = 3
DEFAULT_BASE_BACKOFF_SECONDS: Final[float] = 1.0
DEFAULT_MAX_RETRY_WAIT_SECONDS: Final[float] = 60.0
_CHARS_PER_TOKEN_ESTIMATE: Final[int] = 4

_JITTER_RNG: Final[secrets.SystemRandom] = secrets.SystemRandom()


@dataclass(frozen=True, slots=True)
class DryRunSummary:
    """Zero-egress cost, cache, and redaction preview produced by TriageEngine.dry_run()."""

    total_findings: int
    unique_findings: int
    duplicate_findings: int
    cache_hits: int
    llm_calls_needed: int
    secrets_redacted: int
    truncated_findings: int
    estimated_input_tokens: int
    model_name: str
    prompt_version: str = PROMPT_VERSION


@dataclass(frozen=True, slots=True)
class TriageProgress:
    """Per-finding completion event delivered to an optional progress callback."""

    completed: int
    total: int
    finding: NormalizedFinding
    result: TriageResult
    from_cache: bool
    failed: bool


ProgressCallback = Callable[[TriageProgress], None]
SleepFn = Callable[[float], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class TriageRunResult:
    """Aggregated results and operational telemetry from a full triage run."""

    findings: list[NormalizedFinding]
    results: list[TriageResult]
    total_input_findings: int
    duplicate_findings: int
    cache_hits: int
    llm_calls: int
    failures: int
    redacted_count: int
    truncated_findings: int
    total_input_tokens: int
    total_output_tokens: int
    model_name: str


def _estimate_tokens(text: str) -> int:
    """Estimate token count conservatively (~4 characters per token)."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / _CHARS_PER_TOKEN_ESTIMATE))


def _deduplicate_findings(
    findings: Sequence[NormalizedFinding],
) -> tuple[list[NormalizedFinding], int]:
    """Deduplicate findings by deterministic fingerprint while preserving input order."""
    seen: set[str] = set()
    unique: list[NormalizedFinding] = []
    for finding in findings:
        fp = finding.fingerprint
        if fp not in seen:
            seen.add(fp)
            unique.append(finding)
    return unique, len(findings) - len(unique)


def _is_retryable_response_error(exc: ProviderResponseError) -> bool:
    """Return True for transient 5xx, timeout/transport errors, or malformed LLM output."""
    if exc.status_code is None:
        return True
    return exc.status_code >= 500


class TriageEngine:
    """Resilient async orchestrator for secret-safe, cached, rate-limit-aware VEX triage."""

    def __init__(
        self,
        settings: TriageSettings,
        *,
        provider: BaseLLMProvider | None = None,
        cache: TriageCache | None = None,
        redactor: SecretRedactor | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_backoff_seconds: float = DEFAULT_BASE_BACKOFF_SECONDS,
        max_retry_wait_seconds: float = DEFAULT_MAX_RETRY_WAIT_SECONDS,
        sleep_fn: SleepFn = asyncio.sleep,
    ) -> None:
        if max_retries < 0:
            msg = f"max_retries must be non-negative, got {max_retries}."
            raise ValueError(msg)
        if base_backoff_seconds < 0.0:
            msg = f"base_backoff_seconds must be non-negative, got {base_backoff_seconds}."
            raise ValueError(msg)
        if max_retry_wait_seconds < 0.0:
            msg = f"max_retry_wait_seconds must be non-negative, got {max_retry_wait_seconds}."
            raise ValueError(msg)

        self.settings = settings
        self._provider = provider
        self.cache = cache
        self.max_retries = max_retries
        self.base_backoff_seconds = base_backoff_seconds
        self.max_retry_wait_seconds = max_retry_wait_seconds
        self._sleep_fn = sleep_fn

        extra_secrets: list[str] = []
        if settings.llm_api_key is not None:
            raw_key = settings.llm_api_key.get_secret_value()
            if raw_key:
                extra_secrets.append(raw_key)

        if redactor is not None:
            self.redactor = redactor
        else:
            self.redactor = SecretRedactor(extra_secrets=extra_secrets)
        self._extra_secrets: tuple[str, ...] = tuple(extra_secrets)

    @property
    def model_name(self) -> str:
        """Configured model identifier (or placeholder for dry-run when unset)."""
        return self.settings.llm_model or "<unconfigured>"

    def _compute_retry_delay(
        self,
        attempt: int,
        *,
        retry_after: float | None = None,
    ) -> float:
        """Compute bounded retry delay, honoring Retry-After or exponential backoff + jitter."""
        if retry_after is not None and math.isfinite(retry_after):
            return min(max(retry_after, 0.0), self.max_retry_wait_seconds)

        exponential = self.base_backoff_seconds * (2**attempt)
        jitter = _JITTER_RNG.uniform(0.0, self.base_backoff_seconds * 0.5)
        return min(exponential + jitter, self.max_retry_wait_seconds)

    def _safe_error_message(self, exc: Exception) -> str:
        """Format an exception message safely without leaking API keys or raw secrets."""
        raw = str(exc) or type(exc).__name__
        sanitized, _ = self.redactor.redact_text(raw)
        for secret in self._extra_secrets:
            if secret and secret in sanitized:
                sanitized = sanitized.replace(secret, "[REDACTED]")
        return sanitized

    def _fallback_result(self, finding: NormalizedFinding, error_detail: str) -> TriageResult:
        """Build a safe IN_TRIAGE fallback result when an individual finding fails."""
        return TriageResult(
            finding_id=finding.id,
            vulnerability_name=finding.title,
            state=VexState.IN_TRIAGE,
            justification=None,
            confidence=0.0,
            detail=f"Automated triage failed; manual review required. Reason: {error_detail}",
            remediation=None,
            model_used=self.model_name,
        )

    def dry_run(self, findings: Sequence[NormalizedFinding]) -> DryRunSummary:
        """Inspect redaction, deduplication, cache hits, and token budget with ZERO network I/O."""
        unique_findings, duplicate_count = _deduplicate_findings(findings)
        system_prompt = build_system_prompt()
        system_tokens = _estimate_tokens(system_prompt)

        cache_hits = 0
        llm_calls_needed = 0
        secrets_redacted = 0
        truncated_findings = 0
        estimated_input_tokens = 0

        for finding in unique_findings:
            redacted = self.redactor.redact_finding(finding)
            secrets_redacted += redacted.redacted_count
            if redacted.truncated:
                truncated_findings += 1

            is_cached = (
                self.cache is not None
                and bool(self.settings.llm_model)
                and self.cache.has(finding.fingerprint, self.settings.llm_model, PROMPT_VERSION)
            )
            if is_cached:
                cache_hits += 1
            else:
                llm_calls_needed += 1
                user_prompt = build_user_prompt(redacted)
                estimated_input_tokens += system_tokens + _estimate_tokens(user_prompt)

        return DryRunSummary(
            total_findings=len(findings),
            unique_findings=len(unique_findings),
            duplicate_findings=duplicate_count,
            cache_hits=cache_hits,
            llm_calls_needed=llm_calls_needed,
            secrets_redacted=secrets_redacted,
            truncated_findings=truncated_findings,
            estimated_input_tokens=estimated_input_tokens,
            model_name=self.model_name,
            prompt_version=PROMPT_VERSION,
        )

    async def _triage_single(
        self,
        finding: NormalizedFinding,
        redacted: RedactedFinding,
        *,
        provider: BaseLLMProvider,
        semaphore: asyncio.Semaphore,
        abort_event: asyncio.Event,
        system_prompt: str,
        json_schema: dict[str, object],
    ) -> tuple[TriageResult, bool, bool, int, int]:
        """Triage a single finding with caching, semaphore gating, retry, and error isolation.

        Returns ``(result, from_cache, failed, input_tokens, output_tokens)``.
        """
        fingerprint = finding.fingerprint
        if self.cache is not None:
            cached = self.cache.get(fingerprint, self.settings.llm_model, PROMPT_VERSION)
            if cached is not None:
                return cached, True, False, 0, 0

        user_prompt = build_user_prompt(redacted)
        last_error: Exception | None = None

        for attempt in range(self.max_retries + 1):
            if abort_event.is_set():
                raise asyncio.CancelledError
            try:
                async with semaphore:
                    if abort_event.is_set():
                        raise asyncio.CancelledError
                    response = await provider.generate(
                        system_prompt=system_prompt,
                        user_prompt=user_prompt,
                        json_mode=True,
                        json_schema=json_schema,
                    )

                result = parse_triage_response(
                    response.content,
                    finding=finding,
                    model_used=response.model,
                )

                if self.cache is not None:
                    self.cache.put(fingerprint, self.settings.llm_model, result, PROMPT_VERSION)

                return (
                    result,
                    False,
                    False,
                    response.input_tokens or 0,
                    response.output_tokens or 0,
                )

            except (ProviderAuthError, ProviderConfigError):
                # Never retry bad credentials or misconfiguration — signal immediate abort.
                abort_event.set()
                raise

            except ProviderRateLimitError as exc:
                last_error = exc
                if attempt >= self.max_retries:
                    break
                delay = self._compute_retry_delay(attempt, retry_after=exc.retry_after)
                await self._sleep_fn(delay)

            except ProviderResponseError as exc:
                last_error = exc
                if not _is_retryable_response_error(exc) or attempt >= self.max_retries:
                    break
                delay = self._compute_retry_delay(attempt)
                await self._sleep_fn(delay)

            except Exception as exc:
                last_error = exc
                break

        safe_reason = (
            self._safe_error_message(last_error) if last_error is not None else "Unknown error"
        )
        return self._fallback_result(finding, safe_reason), False, True, 0, 0

    async def triage(
        self,
        findings: Sequence[NormalizedFinding],
        *,
        on_progress: ProgressCallback | None = None,
    ) -> TriageRunResult:
        """Triage a sequence of findings asynchronously with bounded concurrency and resilience."""
        unique_findings, duplicate_count = _deduplicate_findings(findings)
        if not unique_findings:
            return TriageRunResult(
                findings=[],
                results=[],
                total_input_findings=0,
                duplicate_findings=0,
                cache_hits=0,
                llm_calls=0,
                failures=0,
                redacted_count=0,
                truncated_findings=0,
                total_input_tokens=0,
                total_output_tokens=0,
                model_name=self.model_name,
            )

        redacted_pairs: list[RedactedFinding] = []
        total_redacted = 0
        truncated_findings = 0
        for finding in unique_findings:
            redacted = self.redactor.redact_finding(finding)
            redacted_pairs.append(redacted)
            total_redacted += redacted.redacted_count
            if redacted.truncated:
                truncated_findings += 1

        provider = self._provider if self._provider is not None else create_provider(self.settings)
        manage_lifecycle = not provider.is_open

        system_prompt = build_system_prompt()
        json_schema = get_triage_json_schema(provider.provider_name)
        semaphore = asyncio.Semaphore(self.settings.llm_max_concurrency)
        abort_event = asyncio.Event()

        total = len(unique_findings)
        completed_count = 0
        ordered_results: list[TriageResult | None] = [None] * total
        cache_hits = 0
        llm_calls = 0
        failures = 0
        total_input_tokens = 0
        total_output_tokens = 0

        async def _worker(index: int) -> None:
            nonlocal completed_count, cache_hits, llm_calls, failures
            nonlocal total_input_tokens, total_output_tokens

            finding = unique_findings[index]
            redacted = redacted_pairs[index]
            result, from_cache, failed, in_tok, out_tok = await self._triage_single(
                finding,
                redacted,
                provider=provider,
                semaphore=semaphore,
                abort_event=abort_event,
                system_prompt=system_prompt,
                json_schema=json_schema,
            )
            ordered_results[index] = result
            if from_cache:
                cache_hits += 1
            else:
                llm_calls += 1
            if failed:
                failures += 1
            total_input_tokens += in_tok
            total_output_tokens += out_tok

            completed_count += 1
            if on_progress is not None:
                on_progress(
                    TriageProgress(
                        completed=completed_count,
                        total=total,
                        finding=finding,
                        result=result,
                        from_cache=from_cache,
                        failed=failed,
                    )
                )

        if manage_lifecycle:
            await provider.__aenter__()

        try:
            tasks = [asyncio.create_task(_worker(idx)) for idx in range(total)]
            try:
                await asyncio.gather(*tasks)
            except BaseException:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                raise
        finally:
            if manage_lifecycle:
                await provider.aclose()

        final_results = [item for item in ordered_results if item is not None]
        return TriageRunResult(
            findings=unique_findings,
            results=final_results,
            total_input_findings=len(findings),
            duplicate_findings=duplicate_count,
            cache_hits=cache_hits,
            llm_calls=llm_calls,
            failures=failures,
            redacted_count=total_redacted,
            truncated_findings=truncated_findings,
            total_input_tokens=total_input_tokens,
            total_output_tokens=total_output_tokens,
            model_name=self.model_name,
        )
