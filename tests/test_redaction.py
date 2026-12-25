"""Tests for secret redaction helpers and logging filter."""

from __future__ import annotations

import logging

from scanner.redaction import (
    REDACTED,
    SecretRedactingFilter,
    redact_set_cookie_header,
    redact_text,
)


def test_redact_set_cookie_preserves_attributes_hides_value() -> None:
    raw = "lab_session=very-secret-token-xyz; Path=/; SameSite=Lax; HttpOnly"
    masked = redact_set_cookie_header(raw)
    assert "very-secret-token-xyz" not in masked
    assert f"lab_session={REDACTED}" in masked
    assert "SameSite=Lax" in masked
    assert "HttpOnly" in masked


def test_redact_text_scrubs_passwords_and_headers() -> None:
    raw = (
        "Error with pw analyst-lab and Cookie: lab_session=tok123; other=abc "
        "and Authorization: Bearer jwt.token.here"
    )
    cleaned = redact_text(raw, secrets=("analyst-lab",))
    assert "analyst-lab" not in cleaned
    assert "tok123" not in cleaned
    assert "jwt.token.here" not in cleaned
    assert cleaned.count(REDACTED) >= 3


def test_redact_text_truncates_long_input() -> None:
    cleaned = redact_text("x" * 2000, max_length=100)
    assert len(cleaned) < 130
    assert "[truncated]" in cleaned


def test_secret_redacting_log_filter() -> None:
    flt = SecretRedactingFilter(["admin-lab-secret"])
    record = logging.LogRecord(
        name="secops.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Attempted login with %s",
        args=("admin-lab-secret",),
        exc_info=None,
    )
    assert flt.filter(record) is True
    assert "admin-lab-secret" not in record.getMessage()
    assert REDACTED in record.getMessage()


def test_redact_query_secret_and_scoped_refcounts() -> None:
    raw = "GET /callback?token=super-secret-qs&ok=1"
    cleaned = redact_text(raw)
    assert "super-secret-qs" not in cleaned
    assert "token=<REDACTED>" in cleaned
    assert "ok=1" in cleaned

    flt = SecretRedactingFilter()
    with flt.scoped_secrets(["shared-secret"]):
        with flt.scoped_secrets(["shared-secret"]):
            pass
        # Outer scope must still hold the secret active!
        rec = logging.LogRecord("secops.test", logging.INFO, __file__, 1, "pw=shared-secret", (), None)
        flt.filter(rec)
        assert "shared-secret" not in rec.getMessage()
    rec_after = logging.LogRecord("secops.test", logging.INFO, __file__, 1, "pw=shared-secret", (), None)
    flt.filter(rec_after)
    assert "shared-secret" in rec_after.getMessage()


def test_shared_filter_installed_on_scanner_and_httpx_loggers() -> None:
    from scanner.redaction import get_shared_redacting_filter

    flt = get_shared_redacting_filter()
    assert flt in logging.getLogger("secops.scanner").filters
    assert flt in logging.getLogger("httpx").filters


def test_url_encoded_secrets_and_extended_query_keys_redacted() -> None:
    raw = (
        "Failed with p%40ss%2Fword and p%40ss+word "
        "on /cb?access_token=abc&jwt=def&session_id=ghi&csrf_token=jkl&secret_key=mno"
    )
    cleaned = redact_text(raw, secrets=("p@ss/word", "p@ss word"))
    for leaked in ("p%40ss%2Fword", "p%40ss+word", "abc", "def", "ghi", "jkl", "mno"):
        assert leaked not in cleaned
