"""Unit tests for secret redaction, evidence truncation, and zero-mutation guarantees."""

from __future__ import annotations

import copy

from vex_triage.engine.redactor import (
    REDACTED_PLACEHOLDER,
    TRUNCATION_MARKER,
    SecretRedactor,
    redact_text,
)
from vex_triage.models import NormalizedFinding, Severity


def test_redact_http_auth_and_cookie_headers() -> None:
    raw_http = (
        "GET /api/v1/orders HTTP/1.1\r\n"
        "Host: app.example.test\r\n"
        "Authorization: Bearer "
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig1234567890\r\n"
        "Proxy-Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==\r\n"
        "Cookie: session_id=abc999secret; theme=dark\r\n"
        "Set-Cookie: sid=xyz888secret; HttpOnly; Secure\r\n"
    )
    sanitized, count = redact_text(raw_http)

    assert count == 4
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in sanitized
    assert "dXNlcjpzdXBlcnNlY3JldA==" not in sanitized
    assert "abc999secret" not in sanitized
    assert "xyz888secret" not in sanitized
    assert f"Authorization: Bearer {REDACTED_PLACEHOLDER}" in sanitized
    assert f"Proxy-Authorization: Basic {REDACTED_PLACEHOLDER}" in sanitized
    assert f"Cookie: {REDACTED_PLACEHOLDER}" in sanitized
    assert f"Set-Cookie: {REDACTED_PLACEHOLDER}" in sanitized


def test_redact_digest_and_token_auth_schemes() -> None:
    text = (
        'Authorization: Digest username="alice", response="deadbeef"\n'
        "Authorization: Token ghp_1234567890abcdef123456\n"
    )
    sanitized, count = redact_text(text)

    assert count == 2
    assert "deadbeef" not in sanitized
    assert "ghp_1234567890abcdef123456" not in sanitized
    assert f"Authorization: Digest {REDACTED_PLACEHOLDER}" in sanitized
    assert f"Authorization: Token {REDACTED_PLACEHOLDER}" in sanitized


def test_redact_common_secret_patterns_and_pem_keys() -> None:
    jwt_token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJ1c2VyIjoiYWRtaW4ifQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    gh_classic = "ghp_abcdefghijklmnop123456"
    gh_pat = "github_pat_11ABCDEFG_0123456789abcdef"
    gl_token = "glpat-abcdEFGH1234567890"
    sk_key = "sk-live-99887766554433221100"
    google_key = "AIzaSyD-1234567890abcdefGHIJKLMN"
    pem_block = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAnFakeKeyMaterialLine1\n"
        "MIIEowIBAAKCAQEAnFakeKeyMaterialLine2\n"
        "-----END RSA PRIVATE KEY-----"
    )

    sample = (
        f"jwt={jwt_token}\n"
        f"aws={aws_key}\n"
        f"gh1={gh_classic}\n"
        f"gh2={gh_pat}\n"
        f"gl={gl_token}\n"
        f"openai={sk_key}\n"
        f"gcp={google_key}\n"
        f"pem=\n{pem_block}\n"
        'json={"password": "s3cr3tPassword!", "api_key": "my-api-key-val"}\n'
        "url=https://app.example.test/login?passwd=p4ss&access_token=tok99&session_id=sess42&secret=shh&token=t123\n"
    )

    sanitized, count = redact_text(sample)

    for leaked in (
        jwt_token,
        aws_key,
        gh_classic,
        gh_pat,
        gl_token,
        sk_key,
        google_key,
        "MIIEowIBAAKCAQEAnFakeKeyMaterialLine1",
        "s3cr3tPassword!",
        "my-api-key-val",
        "p4ss",
        "tok99",
        "sess42",
        "shh",
        "t123",
    ):
        assert leaked not in sanitized

    assert count >= 14
    assert sanitized.count(REDACTED_PLACEHOLDER) >= 14


def test_redact_finding_does_not_mutate_original_and_counts_dict_secrets() -> None:
    original = NormalizedFinding(
        id="ZAP-10021",
        title="SQL Injection on /login",
        scanner="zap",
        severity=Severity.HIGH,
        description="Response leaked AWS key AKIAIOSFODNN7EXAMPLE and password=hunter2",
        location="https://app.example.test/login?access_token=tok_secret_value&user=alice",
        evidence={
            "request_headers": {
                "Authorization": "Bearer super-secret-bearer-token",
                "Cookie": "sid=cookie-secret-123",
                "X-Safe-Header": "keep-me",
            },
            "body": {
                "password": "top-secret-password",
                "api_key": "sk-proj-1234567890abcdef",
                "username": "alice",
            },
        },
        raw_data={
            "nested": [
                {"session_id": "sess-999", "notes": "github token ghp_abcdef1234567890"},
            ]
        },
    )
    snapshot = copy.deepcopy(original.model_dump())

    redactor = SecretRedactor()
    redacted = redactor.redact_finding(original)

    # Original NormalizedFinding (including nested dicts/lists) is 100% untouched.
    assert original.model_dump() == snapshot

    # Sanitized finding and payload contain zero secrets.
    assert redacted.redacted_count >= 8
    for forbidden in (
        "AKIAIOSFODNN7EXAMPLE",
        "hunter2",
        "tok_secret_value",
        "super-secret-bearer-token",
        "cookie-secret-123",
        "top-secret-password",
        "sk-proj-1234567890abcdef",
        "sess-999",
        "ghp_abcdef1234567890",
    ):
        assert forbidden not in redacted.payload_json

    assert isinstance(redacted.finding.evidence, dict)
    assert redacted.finding.evidence["request_headers"]["X-Safe-Header"] == "keep-me"
    assert (
        redacted.finding.evidence["request_headers"]["Authorization"]
        == f"Bearer {REDACTED_PLACEHOLDER}"
    )
    assert redacted.finding.evidence["request_headers"]["Cookie"] == REDACTED_PLACEHOLDER
    assert redacted.finding.evidence["body"]["username"] == "alice"
    assert redacted.finding.evidence["body"]["password"] == REDACTED_PLACEHOLDER


def test_redactor_enforces_field_and_total_truncation_limits() -> None:
    huge_response = "A" * 10_000
    huge_raw = "B" * 20_000
    finding = NormalizedFinding(
        id="DAST-999",
        title="Oversized HTTP trace",
        scanner="invicti",
        severity=Severity.MEDIUM,
        description="C" * 5_000,
        evidence={"http_response": huge_response, "extra": "D" * 5_000},
        raw_data={"blob": huge_raw},
    )

    redactor = SecretRedactor(max_field_chars=500, max_total_chars=1_200)
    redacted = redactor.redact_finding(finding)

    assert redacted.truncated is True
    assert len(redacted.payload_json) <= 1_200
    assert TRUNCATION_MARKER in redacted.payload_json
    assert isinstance(redacted.finding.evidence, dict)
    assert len(redacted.finding.evidence["http_response"]) <= 500
    assert redacted.finding.evidence["http_response"].endswith(TRUNCATION_MARKER)
    # Original finding remains completely untruncated.
    assert isinstance(finding.evidence, dict)
    assert len(finding.evidence["http_response"]) == 10_000
