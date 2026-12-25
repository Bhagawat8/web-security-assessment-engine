"""Tests for strict security header and cookie parsers."""

from __future__ import annotations

from scanner.parsers import (
    analyze_cache_control,
    analyze_content_type_options,
    analyze_framing_protection,
    parse_set_cookie,
    select_target_cookies,
)


def test_framing_csp_precedence_weak_overrides_xfo_deny() -> None:
    """Enforced CSP frame-ancestors * MUST fail even when X-Frame-Options: DENY is set."""
    analysis = analyze_framing_protection(
        csp_headers=["frame-ancestors *"],
        csp_report_only_headers=[],
        xfo_headers=["DENY"],
    )
    assert analysis.protected is False
    assert analysis.mechanism == "csp_frame_ancestors"
    assert analysis.csp_overrides_xfo is True
    assert "precedence" in analysis.summary.lower()


def test_framing_csp_precedence_report_only_not_enforced() -> None:
    """Content-Security-Policy-Report-Only alone does NOT enforce framing protection."""
    analysis = analyze_framing_protection(
        csp_headers=[],
        csp_report_only_headers=["frame-ancestors 'none'"],
        xfo_headers=[],
    )
    assert analysis.protected is False
    assert analysis.has_report_only_csp is True
    assert "not enforced" in analysis.evidence.lower()


def test_framing_csp_none_and_self_pass() -> None:
    for directive in ("frame-ancestors 'none'", "default-src 'self'; frame-ancestors 'self'"):
        res = analyze_framing_protection([directive], [], [])
        assert res.protected is True
        assert res.mechanism == "csp_frame_ancestors"


def test_framing_csp_explicit_origin_passes_and_bare_scheme_fails() -> None:
    ok = analyze_framing_protection(["frame-ancestors https://portal.example.com"], [], [])
    assert ok.protected is True
    bad = analyze_framing_protection(["frame-ancestors https:"], [], ["DENY"])
    assert bad.protected is False


def test_framing_csp_mixed_none_and_origin_fails() -> None:
    res = analyze_framing_protection(["frame-ancestors 'none' https://evil.example"], [], [])
    assert res.protected is False


def test_framing_csp_first_duplicate_directive_wins() -> None:
    res = analyze_framing_protection(
        ["frame-ancestors *; frame-ancestors 'none'"],
        [],
        ["DENY"],
    )
    assert res.protected is False


def test_framing_csp_comma_joined_policies_intersect() -> None:
    res = analyze_framing_protection(
        ["frame-ancestors *, frame-ancestors 'none'"],
        [],
        [],
    )
    assert res.protected is True
    assert res.has_conflicting_policies is True


def test_framing_xfo_valid_and_invalid_values() -> None:
    assert analyze_framing_protection([], [], ["DENY"]).protected is True
    assert analyze_framing_protection([], [], [" sameorigin "]).protected is True
    assert analyze_framing_protection([], [], ["ALLOW-FROM https://a.example"]).protected is False
    assert analyze_framing_protection([], [], ["ALLOWALL"]).protected is False
    assert analyze_framing_protection([], [], ["DENY", "SAMEORIGIN"]).protected is False


def test_content_type_options() -> None:
    assert analyze_content_type_options(["nosniff"]).passed is True
    assert analyze_content_type_options([" NOSNIFF "]).passed is True
    assert analyze_content_type_options(["nosniff", "nosniff"]).passed is True
    assert analyze_content_type_options(["nosniff", "sniff"]).passed is False
    assert analyze_content_type_options([]).passed is False


def test_cache_control_directives() -> None:
    assert analyze_cache_control(["no-store"]).passed is True
    assert analyze_cache_control(["no-cache, no-store, must-revalidate"]).passed is True
    assert analyze_cache_control(["public, max-age=60"]).passed is False
    assert analyze_cache_control(["private"]).passed is False
    assert analyze_cache_control(["no-cache"]).passed is False
    assert analyze_cache_control(["x-no-store"]).passed is False
    assert analyze_cache_control([]).passed is False


def test_set_cookie_parsing_and_filtering() -> None:
    headers = [
        "tracking=abc; Path=/; HttpOnly; SameSite=Strict",
        "lab_session=old; Path=/; Max-Age=0",
        "lab_session=supersecret123; Path=/; SameSite=Lax; HttpOnly",
    ]
    selected = select_target_cookies(headers, "lab_session")
    assert len(selected) == 1
    cookie = selected[0]
    assert cookie.httponly is True
    assert cookie.samesite == "Lax"
    assert "supersecret123" not in cookie.redacted()
    assert "<REDACTED>" in cookie.redacted()


def test_set_cookie_duplicate_samesite_recorded() -> None:
    parsed = parse_set_cookie("lab_session=tok; SameSite=Strict; SameSite=None")
    assert parsed is not None
    assert parsed.samesite_occurrences == ("Strict", "None")
    assert parsed.samesite == "None"


def test_framing_csp_strict_host_and_wildcard_validation() -> None:
    # Broad TLD wildcards, bare garbage words, and out-of-range ports must fail.
    for bad in (
        "frame-ancestors https://*.com",
        "frame-ancestors http://*.org",
        "frame-ancestors *.com",
        "frame-ancestors foo",
        "frame-ancestors https://example.com:99999",
        "frame-ancestors https://example.com:0",
    ):
        res = analyze_framing_protection([bad], [], ["DENY"])
        assert res.protected is False, f"Expected failure for {bad!r}"

    # Valid explicit origins, subdomains, localhost, IPv4, IPv6 must pass.
    for good in (
        "frame-ancestors https://*.example.com",
        "frame-ancestors http://localhost:8080",
        "frame-ancestors http://[::1]:8080",
        "frame-ancestors http://127.0.0.1:8081",
    ):
        res = analyze_framing_protection([good], [], [])
        assert res.protected is True, f"Expected pass for {good!r}"


def test_set_cookie_expires_deletion_and_max_age_precedence() -> None:
    headers = [
        "lab_session=old; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        "lab_session=active; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=3600; HttpOnly; SameSite=Lax",
        "lab_session=future; Path=/; Expires=Wed, 01 Jan 2099 00:00:00 GMT; HttpOnly; SameSite=Strict",
    ]
    selected = select_target_cookies(headers, "lab_session")
    # First entry is deleted via past Expires; second stays active because Max-Age overrides Expires.
    assert [c.value for c in selected] == ["active", "future"]


def test_cache_control_rfc9111_edge_cases() -> None:
    # Malformed argument on no-store must fail (RFC 9111 §5.2).
    assert analyze_cache_control(["no-store=false"]).passed is False
    assert analyze_cache_control(['no-store="foo"']).passed is False
    # must-understand permits caches to ignore no-store (RFC 9111 §5.2.2.3).
    assert analyze_cache_control(["must-understand, no-store"]).passed is False
    # Quoted comma inside another directive must not corrupt parsing.
    assert analyze_cache_control(['no-cache="Set-Cookie, Authorization", no-store']).passed is True


def test_set_cookie_ctl_size_limit_and_duplicates() -> None:
    assert parse_set_cookie("lab_session=abc\x00def; HttpOnly") is None
    assert parse_set_cookie(f"lab_session={'a' * 4100}; HttpOnly") is None
    dup = parse_set_cookie("lab_session=tok; HttpOnly; HttpOnly; Max-Age=60; Max-Age=120")
    assert dup is not None
    assert dup.max_age == 120
    assert "httponly" in dup.duplicate_attributes
    assert "max-age" in dup.duplicate_attributes


def test_framing_multiple_failing_policies_combine_reasons() -> None:
    res = analyze_framing_protection(
        ["frame-ancestors *, frame-ancestors https://*.com"],
        [],
        ["DENY"],
    )
    assert res.protected is False
    assert "*" in res.summary
    assert "https://*.com" in res.summary
