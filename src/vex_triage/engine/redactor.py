"""Secret redaction and bounded evidence truncation prior to LLM egress."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from vex_triage.models import NormalizedFinding

REDACTED_PLACEHOLDER: Final[str] = "[REDACTED]"
TRUNCATION_MARKER: Final[str] = "...[TRUNCATED]"
DEFAULT_MAX_FIELD_CHARS: Final[int] = 4_000
DEFAULT_MAX_TOTAL_CHARS: Final[int] = 12_000

_SENSITIVE_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "token",
        "auth_token",
        "id_token",
        "refresh_token",
        "csrf_token",
        "xsrf_token",
        "api_key",
        "apikey",
        "x_api_key",
        "x_goog_api_key",
        "x_auth_token",
        "x_csrf_token",
        "x_xsrf_token",
        "x_access_token",
        "access_token",
        "session_id",
        "sessionid",
        "private_key",
        "sig",
        "signature",
    }
)

_AUTH_HEADER_NAMES: Final[frozenset[str]] = frozenset(
    {
        "authorization",
        "proxy-authorization",
    }
)

_SECRET_HEADER_NAMES: Final[frozenset[str]] = frozenset(
    {
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-goog-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-access-token",
        "api-key",
    }
)

_SENSITIVE_KEY_PATTERN: Final[str] = (
    r"(?:password|passwd|pwd|secret|client[_-]?secret|token|auth[_-]?token|"
    r"id[_-]?token|refresh[_-]?token|csrf[_-]?token|xsrf[_-]?token|api[_-]?key|"
    r"x[_-]?api[_-]?key|x[_-]?goog[_-]?api[_-]?key|x[_-]?auth[_-]?token|"
    r"x[_-]?csrf[_-]?token|x[_-]?xsrf[_-]?token|x[_-]?access[_-]?token|"
    r"access[_-]?token|session[_-]?id|private[_-]?key|sig|signature)"
)

_PEM_BEGIN_RE: Final[re.Pattern[str]] = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}?PRIVATE KEY-----")
_PEM_END_RE: Final[re.Pattern[str]] = re.compile(r"-----END [A-Z0-9 ]{0,40}?PRIVATE KEY-----")

_AUTH_HEADER_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?im)^([ \t]*+(?:Proxy-)?Authorization[ \t]*+:[ \t]*+)"
    r"(?:(Bearer|Basic|Digest|Token)[ \t]++)?([^\r\n \t][^\r\n]*+)"
)

_AUTH_INLINE_SCHEME_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b((?:Bearer|Basic|Digest|Token)[ \t]++)([A-Za-z0-9._~+/=-]{8,}+)"
)

_SECRET_HEADER_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?im)^([ \t]*+(?:(?:Set-)?Cookie|X-API-Key|X-Goog-API-Key|X-Auth-Token|"
    r"X-CSRF-Token|X-XSRF-Token|X-Access-Token|API-Key)[ \t]*+:[ \t]*+)([^\r\n \t][^\r\n]*+)"
)

_JWT_RE: Final[re.Pattern[str]] = re.compile(
    r"\beyJ[A-Za-z0-9_-]{4,}+\.[A-Za-z0-9_-]{4,}+\.[A-Za-z0-9_-]{4,}+(?![\w-])"
)

_AWS_ACCESS_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")

_GITHUB_CLASSIC_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,}+\b")

_GITHUB_PAT_RE: Final[re.Pattern[str]] = re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}+\b")

_GITLAB_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\bglpat-[A-Za-z0-9_-]{10,}+(?![\w-])")

_GENERIC_SK_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\bsk-[A-Za-z0-9_-]{12,}+(?![\w-])")

_GOOGLE_API_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\bAIza[0-9A-Za-z_-]{16,}+(?![\w-])")

_ESCAPED_JSON_SECRET_FIELD_RE: Final[re.Pattern[str]] = re.compile(
    rf"(?i)(\\++[\"']{_SENSITIVE_KEY_PATTERN}\\++[\"'][ \t\r\n]*+:[ \t\r\n]*+\\++[\"'])"
    r"([^\"'\\\r\n]++)(\\++[\"'])"
)

_DOUBLE_QUOTED_JSON_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    rf'(?i)((?<!\\)"{_SENSITIVE_KEY_PATTERN}"[ \t\r\n]*+:[ \t\r\n]*+")'
    r'((?:[^"\\\r\n]|\\.)++)(")'
)

_SINGLE_QUOTED_JSON_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    rf"(?i)((?<!\\)'{_SENSITIVE_KEY_PATTERN}'[ \t\r\n]*+:[ \t\r\n]*+')"
    r"((?:[^'\\\r\n]|\\.)++)(')"
)

_URLENCODED_KV_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    rf"(?i)((?:%3f|%26){_SENSITIVE_KEY_PATTERN}%3d)"
    r"((?:(?!%26)[^\s&;'\"\\\r\n#<>)\]])++)"
)

_KV_SECRET_FIELD_RE: Final[re.Pattern[str]] = re.compile(
    rf"(?i)((?:^|[?&;\s\"'(]){_SENSITIVE_KEY_PATTERN}[ \t]*+=[ \t]*+)"
    r"([^\s&;'\"\\\r\n#<>)\]]++)"
)


def _normalize_key_name(key: str) -> str:
    return key.strip().lower().replace("-", "_")


def _truncate_text(text: str, max_chars: int) -> tuple[str, bool]:
    """Truncate text cleanly to max_chars with an explicit truncation marker."""
    if len(text) <= max_chars:
        return text, False
    if max_chars <= len(TRUNCATION_MARKER):
        return TRUNCATION_MARKER[:max_chars], True
    keep = max_chars - len(TRUNCATION_MARKER)
    return f"{text[:keep]}{TRUNCATION_MARKER}", True


def _redact_auth_value(value: str) -> tuple[str, int]:
    """Redact an Authorization header value while preserving auth scheme if present."""
    stripped = value.strip()
    if not stripped or stripped == REDACTED_PLACEHOLDER:
        return value, 0
    parts = stripped.split(None, 1)
    if len(parts) == 2 and parts[0].lower() in {"bearer", "basic", "digest", "token"}:
        if parts[1].strip() == REDACTED_PLACEHOLDER:
            return value, 0
        return f"{parts[0]} {REDACTED_PLACEHOLDER}", 1
    return REDACTED_PLACEHOLDER, 1


def _redact_pem_blocks(text: str) -> tuple[str, int]:
    """Scrub PEM private key blocks in strictly O(N) time without regex backtracking."""
    if "PRIVATE KEY-----" not in text or "-----BEGIN " not in text or "-----END " not in text:
        return text, 0

    parts: list[str] = []
    cursor = 0
    count = 0
    while True:
        begin_match = _PEM_BEGIN_RE.search(text, cursor)
        if begin_match is None:
            break
        end_match = _PEM_END_RE.search(text, begin_match.end())
        if end_match is None:
            break
        parts.append(text[cursor : begin_match.start()])
        parts.append(REDACTED_PLACEHOLDER)
        count += 1
        cursor = end_match.end()

    if count == 0:
        return text, 0
    parts.append(text[cursor:])
    return "".join(parts), count


def redact_text(
    text: str,
    *,
    extra_secrets: Sequence[str] = (),
) -> tuple[str, int]:
    """Scrub secrets, credentials, cookies, keys, and tokens from arbitrary text.

    Returns a tuple of ``(sanitized_text, redaction_count)``.
    """
    if not text:
        return text, 0

    result = text
    count = 0

    # 1. Exact runtime secrets first (e.g., configured LLM_API_KEY).
    for secret in extra_secrets:
        if secret and secret in result:
            occurrences = result.count(secret)
            result = result.replace(secret, REDACTED_PLACEHOLDER)
            count += occurrences

    # 2. PEM private key blocks (multiline, strictly linear-time).
    result, pem_count = _redact_pem_blocks(result)
    count += pem_count

    # 3. HTTP Authorization / Proxy-Authorization header lines.
    def _replace_auth_line(match: re.Match[str]) -> str:
        nonlocal count
        prefix = match.group(1)
        scheme = match.group(2)
        secret_part = match.group(3).strip()
        if secret_part == REDACTED_PLACEHOLDER:
            return match.group(0)
        count += 1
        if scheme:
            return f"{prefix}{scheme} {REDACTED_PLACEHOLDER}"
        return f"{prefix}{REDACTED_PLACEHOLDER}"

    result = _AUTH_HEADER_LINE_RE.sub(_replace_auth_line, result)

    # 4. Sensitive HTTP header lines (Cookie, Set-Cookie, X-API-Key, X-Auth-Token, X-CSRF-Token).
    def _replace_secret_header_line(match: re.Match[str]) -> str:
        nonlocal count
        prefix = match.group(1)
        header_val = match.group(2).strip()
        if header_val == REDACTED_PLACEHOLDER:
            return match.group(0)
        count += 1
        return f"{prefix}{REDACTED_PLACEHOLDER}"

    result = _SECRET_HEADER_LINE_RE.sub(_replace_secret_header_line, result)

    # 5. Inline auth schemes (e.g., "Bearer eyJ..." outside header line start).
    def _replace_inline_auth(match: re.Match[str]) -> str:
        nonlocal count
        scheme_prefix = match.group(1)
        credential = match.group(2)
        if credential == REDACTED_PLACEHOLDER:
            return match.group(0)
        count += 1
        return f"{scheme_prefix}{REDACTED_PLACEHOLDER}"

    result = _AUTH_INLINE_SCHEME_RE.sub(_replace_inline_auth, result)

    # 6. Structured secret token patterns.
    for pattern in (
        _JWT_RE,
        _AWS_ACCESS_KEY_RE,
        _GITHUB_PAT_RE,
        _GITHUB_CLASSIC_TOKEN_RE,
        _GITLAB_TOKEN_RE,
        _GENERIC_SK_KEY_RE,
        _GOOGLE_API_KEY_RE,
    ):
        result, n_subs = pattern.subn(REDACTED_PLACEHOLDER, result)
        count += n_subs

    # 7. JSON-encoded sensitive fields (including nested/stringified escaped JSON).
    def _replace_json_secret(match: re.Match[str]) -> str:
        nonlocal count
        val = match.group(2)
        if val == REDACTED_PLACEHOLDER:
            return match.group(0)
        count += 1
        return f"{match.group(1)}{REDACTED_PLACEHOLDER}{match.group(3)}"

    for json_pattern in (
        _ESCAPED_JSON_SECRET_FIELD_RE,
        _DOUBLE_QUOTED_JSON_SECRET_RE,
        _SINGLE_QUOTED_JSON_SECRET_RE,
    ):
        result = json_pattern.sub(_replace_json_secret, result)

    # 8. Query string / key=value sensitive parameters (including URL-encoded redirects).
    def _replace_kv_secret(match: re.Match[str]) -> str:
        nonlocal count
        val = match.group(2)
        if val == REDACTED_PLACEHOLDER:
            return match.group(0)
        count += 1
        return f"{match.group(1)}{REDACTED_PLACEHOLDER}"

    result = _URLENCODED_KV_SECRET_RE.sub(_replace_kv_secret, result)
    result = _KV_SECRET_FIELD_RE.sub(_replace_kv_secret, result)

    return result, count


@dataclass(frozen=True, slots=True)
class RedactedFinding:
    """Sanitized finding copy, bounded egress payload, and redaction telemetry."""

    finding: NormalizedFinding
    payload_json: str
    redacted_count: int
    truncated: bool


class SecretRedactor:
    """Deep-copy sanitizer that scrubs secrets and bounds payload size before LLM egress."""

    def __init__(
        self,
        *,
        max_field_chars: int = DEFAULT_MAX_FIELD_CHARS,
        max_total_chars: int = DEFAULT_MAX_TOTAL_CHARS,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        if max_field_chars <= 0:
            msg = f"max_field_chars must be positive, got {max_field_chars}."
            raise ValueError(msg)
        if max_total_chars <= 0:
            msg = f"max_total_chars must be positive, got {max_total_chars}."
            raise ValueError(msg)

        self.max_field_chars = max_field_chars
        self.max_total_chars = max_total_chars
        self._extra_secrets: tuple[str, ...] = tuple(s for s in extra_secrets if s)

    def redact_text(self, text: str) -> tuple[str, int]:
        """Redact secrets from a single string using this redactor's configuration."""
        return redact_text(text, extra_secrets=self._extra_secrets)

    def _sanitize_value(
        self,
        value: Any,
        *,
        apply_field_limit: bool,
    ) -> tuple[Any, int, bool]:
        """Recursively sanitize dicts, lists, and strings without mutating inputs."""
        if isinstance(value, str):
            redacted_str, count = self.redact_text(value)
            truncated = False
            if apply_field_limit:
                redacted_str, truncated = _truncate_text(redacted_str, self.max_field_chars)
            return redacted_str, count, truncated

        if isinstance(value, list | tuple | set):
            new_list: list[Any] = []
            total_count = 0
            any_truncated = False
            for item in value:
                sanitized_item, c, trunc = self._sanitize_value(
                    item,
                    apply_field_limit=apply_field_limit,
                )
                new_list.append(sanitized_item)
                total_count += c
                any_truncated = any_truncated or trunc
            if isinstance(value, tuple):
                return tuple(new_list), total_count, any_truncated
            return new_list, total_count, any_truncated

        if isinstance(value, dict):
            new_dict: dict[str, Any] = {}
            total_count = 0
            any_truncated = False
            for raw_key, raw_val in value.items():
                key_str = str(raw_key)
                lower_key = key_str.strip().lower()
                norm_key = _normalize_key_name(key_str)

                if lower_key in _AUTH_HEADER_NAMES:
                    if isinstance(raw_val, str):
                        redacted_auth, c = _redact_auth_value(raw_val)
                        new_dict[key_str] = redacted_auth
                        total_count += c
                    elif raw_val is not None:
                        new_dict[key_str] = REDACTED_PLACEHOLDER
                        total_count += 1
                    else:
                        new_dict[key_str] = None
                    continue

                if lower_key in _SECRET_HEADER_NAMES or norm_key in _SENSITIVE_FIELD_NAMES:
                    if isinstance(raw_val, str):
                        if raw_val.strip() and raw_val.strip() != REDACTED_PLACEHOLDER:
                            new_dict[key_str] = REDACTED_PLACEHOLDER
                            total_count += 1
                        else:
                            new_dict[key_str] = raw_val
                    elif raw_val is not None:
                        new_dict[key_str] = REDACTED_PLACEHOLDER
                        total_count += 1
                    else:
                        new_dict[key_str] = None
                    continue

                sanitized_val, c, trunc = self._sanitize_value(
                    raw_val,
                    apply_field_limit=apply_field_limit,
                )
                new_dict[key_str] = sanitized_val
                total_count += c
                any_truncated = any_truncated or trunc
            return new_dict, total_count, any_truncated

        return copy.deepcopy(value), 0, False

    def _serialize_bounded_payload(
        self,
        sanitized: NormalizedFinding,
        already_truncated: bool,
    ) -> tuple[str, bool]:
        """Serialize a sanitized finding into a JSON payload bounded by max_total_chars."""
        payload: dict[str, Any] = {
            "id": sanitized.id,
            "title": sanitized.title,
            "scanner": sanitized.scanner,
            "severity": sanitized.severity.value,
            "component": sanitized.component,
            "version": sanitized.version,
            "purl": sanitized.purl,
            "cwe": sanitized.cwe,
            "location": sanitized.location,
            "description": sanitized.description,
            "evidence": sanitized.evidence,
            "raw_data": sanitized.raw_data,
        }
        # Strip None/empty optional fields to keep token usage lean.
        compact_payload = {
            k: v for k, v in payload.items() if v is not None and (v != {} and v != [])
        }
        truncated = already_truncated

        def _dump(obj: dict[str, Any]) -> str:
            return json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)

        serialized = _dump(compact_payload)
        if len(serialized) <= self.max_total_chars:
            return serialized, truncated

        # Progressively shed/truncate lower-priority large fields to fit budget cleanly.
        for large_key in ("raw_data", "evidence", "description"):
            if large_key not in compact_payload:
                continue
            current_val = compact_payload[large_key]
            without_field = {k: v for k, v in compact_payload.items() if k != large_key}
            base_len = len(_dump(without_field))
            overhead = len(json.dumps(large_key)) + 8
            remaining = self.max_total_chars - base_len - overhead

            if remaining <= len(TRUNCATION_MARKER) + 4:
                compact_payload[large_key] = TRUNCATION_MARKER
                truncated = True
            else:
                text_repr = (
                    current_val
                    if isinstance(current_val, str)
                    else json.dumps(current_val, ensure_ascii=False, sort_keys=True, default=str)
                )
                clipped, _ = _truncate_text(text_repr, remaining)
                compact_payload[large_key] = clipped
                truncated = True

            serialized = _dump(compact_payload)
            if len(serialized) <= self.max_total_chars:
                return serialized, truncated

        # Final hard cap guarantee if max_total_chars is very small.
        bounded, final_trunc = _truncate_text(serialized, self.max_total_chars)
        return bounded, truncated or final_trunc

    def redact_finding(self, finding: NormalizedFinding) -> RedactedFinding:
        """Return a sanitized deep copy and bounded JSON payload without mutating finding."""
        total_redacted = 0
        any_truncated = False

        raw_dict = copy.deepcopy(finding.model_dump())

        for field_name in (
            "id",
            "title",
            "scanner",
            "description",
            "location",
            "component",
            "version",
            "purl",
        ):
            val = raw_dict.get(field_name)
            if isinstance(val, str):
                cleaned, c = self.redact_text(val)
                total_redacted += c
                cleaned, trunc = _truncate_text(cleaned, self.max_field_chars)
                any_truncated = any_truncated or trunc
                raw_dict[field_name] = cleaned

        if raw_dict.get("evidence") is not None:
            cleaned_ev, c, trunc = self._sanitize_value(
                raw_dict["evidence"],
                apply_field_limit=True,
            )
            raw_dict["evidence"] = cleaned_ev
            total_redacted += c
            any_truncated = any_truncated or trunc

        if raw_dict.get("raw_data"):
            cleaned_raw, c, trunc = self._sanitize_value(
                raw_dict["raw_data"],
                apply_field_limit=True,
            )
            raw_dict["raw_data"] = cleaned_raw
            total_redacted += c
            any_truncated = any_truncated or trunc

        sanitized_finding = NormalizedFinding.model_validate(raw_dict)
        payload_json, payload_truncated = self._serialize_bounded_payload(
            sanitized_finding,
            already_truncated=any_truncated,
        )

        return RedactedFinding(
            finding=sanitized_finding,
            payload_json=payload_json,
            redacted_count=total_redacted,
            truncated=payload_truncated,
        )

    def redact_findings(
        self,
        findings: Sequence[NormalizedFinding],
    ) -> tuple[list[RedactedFinding], int]:
        """Redact a batch of findings and return ``(redacted_findings, total_redacted_count)``."""
        redacted_items: list[RedactedFinding] = []
        total_count = 0
        for finding in findings:
            item = self.redact_finding(finding)
            redacted_items.append(item)
            total_count += item.redacted_count
        return redacted_items, total_count
