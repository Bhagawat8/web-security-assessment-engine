"""Unauthenticated (public-context) security checks: WEB-001, 002, 005, 008."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from ..http_client import SafeHttpError
from ..models import CheckResult
from ..parsers import analyze_content_type_options, analyze_framing_protection
from ..redaction import redact_text

if TYPE_CHECKING:
    from . import ScanContext

_HTML_MEDIA_TYPES: frozenset[str] = frozenset({"text/html", "application/xhtml+xml"})
_FRAMING_LIMITS_NOTE = (
    "Limits: header checks only reflect the scanned path and enforced HTTP headers; "
    "they do not protect against DoubleClickjacking (top-level attacks), legacy browsers "
    "without CSP/XFO support, reverse proxies stripping headers, or Report-Only policies. "
    "Note CSP3 treats http:// sources as matching https:// upgrades, and strict domain "
    "matching does not treat literal IP addresses as domain hosts."
)


def _normalize_path_for_compare(path: str) -> str:
    """Normalize trailing slashes so /login/ matches /login consistently."""
    return path.rstrip("/") or "/"


def _base_media_type(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()


def _contains_json_key_recursive(obj: Any, target_key: str) -> tuple[bool, Any]:
    """Recursively inspect parsed JSON for target_key; return (found, value)."""
    if isinstance(obj, dict):
        if target_key in obj:
            return True, obj[target_key]
        for value in obj.values():
            found, matched = _contains_json_key_recursive(value, target_key)
            if found:
                return True, matched
    elif isinstance(obj, list):
        for item in obj:
            found, matched = _contains_json_key_recursive(item, target_key)
            if found:
                return True, matched
    return False, None


def _matches_indicator(body_text: str, json_key: str, text_indicator: str) -> tuple[bool, str]:
    """Check whether a response body contains a configured protected indicator."""
    try:
        parsed = json.loads(body_text)
    except (ValueError, TypeError):
        parsed = None

    if parsed is not None:
        if json_key:
            found, value = _contains_json_key_recursive(parsed, json_key)
            # Treat None, empty string/container, False, and 0 as non-exposure.
            if found and bool(value):
                return True, f"JSON field '{json_key}' present"
            # Avoid false positives on JSON error payloads that merely mention the indicator
            # in prose (e.g. {"error": "login_required", "message": "Synthetic profile required"}).
            if isinstance(parsed, dict) and "error" in parsed and not found:
                return False, ""

    if text_indicator and text_indicator in body_text:
        return True, f"configured marker '{text_indicator}' present"

    return False, ""


def check_web_001_framing_protection(ctx: "ScanContext") -> CheckResult:
    """WEB-001: Verify enforced CSP frame-ancestors or X-Frame-Options."""
    resource = ctx.config.paths.catalog_path
    secrets = ctx.config.secrets()

    try:
        resp = ctx.fetch_public_cached(resource)
    except SafeHttpError as exc:
        return CheckResult(
            check_id="WEB-001",
            title="Framing protection",
            resource=resource,
            auth_context="public",
            status="error",
            evidence="",
            explanation=redact_text(f"Failed to fetch {resource}: {exc}", secrets),
            remediation="",
        )

    if resp.status_code == 404:
        return CheckResult(
            check_id="WEB-001",
            title="Framing protection",
            resource=resource,
            auth_context="public",
            status="error",
            evidence="HTTP 404",
            explanation=f"Resource '{resource}' was not found (HTTP 404); coverage gap recorded.",
            remediation="",
        )

    if resp.status_code >= 500:
        return CheckResult(
            check_id="WEB-001",
            title="Framing protection",
            resource=resource,
            auth_context="public",
            status="error",
            evidence=f"HTTP {resp.status_code}",
            explanation=f"Resource '{resource}' returned server error HTTP {resp.status_code}.",
            remediation="",
        )

    media_type = _base_media_type(resp.content_type)
    if media_type and media_type not in _HTML_MEDIA_TYPES:
        return CheckResult(
            check_id="WEB-001",
            title="Framing protection",
            resource=resource,
            auth_context="public",
            status="not_applicable",
            evidence=f"HTTP {resp.status_code}; Content-Type: {redact_text(resp.content_type, secrets, max_length=120)}",
            explanation=(
                f"Framing protection headers apply to renderable HTML pages, not '{media_type}' responses."
            ),
            remediation="",
        )

    if resp.status_code in (401, 403):
        return CheckResult(
            check_id="WEB-001",
            title="Framing protection",
            resource=resource,
            auth_context="public",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code}",
            explanation=(
                f"Public resource '{resource}' returned HTTP {resp.status_code}; "
                "framing policy of the intended HTML page could not be assessed."
            ),
            remediation="",
        )

    analysis = analyze_framing_protection(
        resp.get_headers("content-security-policy"),
        resp.get_headers("content-security-policy-report-only"),
        resp.get_headers("x-frame-options"),
    )
    safe_evidence = redact_text(analysis.evidence, secrets, max_length=500)

    if analysis.protected:
        return CheckResult(
            check_id="WEB-001",
            title="Framing protection",
            resource=resource,
            auth_context="public",
            status="pass",
            evidence=safe_evidence,
            explanation=f"{analysis.summary} {_FRAMING_LIMITS_NOTE}",
            remediation="",
        )

    return CheckResult(
        check_id="WEB-001",
        title="Framing protection",
        resource=resource,
        auth_context="public",
        status="fail",
        evidence=safe_evidence,
        explanation=f"{analysis.summary} {_FRAMING_LIMITS_NOTE}",
        remediation=(
            "Send HTTP header 'Content-Security-Policy: frame-ancestors 'none'' "
            "(or 'self' / explicit trusted origins) and optionally fallback "
            "'X-Frame-Options: DENY' (or 'SAMEORIGIN'). Do not rely on Report-Only "
            "or obsolete ALLOW-FROM."
        ),
        severity="medium",
        rationale=(
            "Without an enforced framing restriction, interactive HTML pages can be "
            "embedded in attacker-controlled frames to enable clickjacking attacks."
        ),
    )


def check_web_002_mime_sniffing(ctx: "ScanContext") -> CheckResult:
    """WEB-002: Verify X-Content-Type-Options: nosniff."""
    resource = ctx.config.paths.catalog_path
    secrets = ctx.config.secrets()

    try:
        resp = ctx.fetch_public_cached(resource)
    except SafeHttpError as exc:
        return CheckResult(
            check_id="WEB-002",
            title="MIME sniffing protection",
            resource=resource,
            auth_context="public",
            status="error",
            evidence="",
            explanation=redact_text(f"Failed to fetch {resource}: {exc}", secrets),
            remediation="",
        )

    if resp.status_code == 404:
        return CheckResult(
            check_id="WEB-002",
            title="MIME sniffing protection",
            resource=resource,
            auth_context="public",
            status="error",
            evidence="HTTP 404",
            explanation=f"Resource '{resource}' was not found (HTTP 404); coverage gap recorded.",
            remediation="",
        )

    if resp.status_code >= 500:
        return CheckResult(
            check_id="WEB-002",
            title="MIME sniffing protection",
            resource=resource,
            auth_context="public",
            status="error",
            evidence=f"HTTP {resp.status_code}",
            explanation=f"Resource '{resource}' returned server error HTTP {resp.status_code}.",
            remediation="",
        )

    media_type = _base_media_type(resp.content_type)
    if resp.status_code in (401, 403) and (not media_type or media_type in _HTML_MEDIA_TYPES):
        return CheckResult(
            check_id="WEB-002",
            title="MIME sniffing protection",
            resource=resource,
            auth_context="public",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code}",
            explanation=(
                f"Public resource '{resource}' returned HTTP {resp.status_code}; "
                "MIME sniffing header on the intended page could not be assessed."
            ),
            remediation="",
        )

    analysis = analyze_content_type_options(resp.get_headers("x-content-type-options"))
    safe_evidence = redact_text(analysis.evidence, secrets, max_length=250)

    if analysis.passed:
        return CheckResult(
            check_id="WEB-002",
            title="MIME sniffing protection",
            resource=resource,
            auth_context="public",
            status="pass",
            evidence=safe_evidence,
            explanation=(
                f"{analysis.summary}. Note: effectiveness also depends on serving accurate "
                "Content-Type headers (including charset for HTML)."
            ),
            remediation="",
        )

    return CheckResult(
        check_id="WEB-002",
        title="MIME sniffing protection",
        resource=resource,
        auth_context="public",
        status="fail",
        evidence=safe_evidence,
        explanation=f"{analysis.summary}",
        remediation=(
            "Return 'X-Content-Type-Options: nosniff' on HTTP responses and ensure "
            "each response carries an accurate Content-Type header."
        ),
        severity="low",
        rationale=(
            "Missing or invalid nosniff directives allow browsers to MIME-sniff responses, "
            "potentially executing non-script content as HTML or JavaScript."
        ),
    )


def check_web_005_auth_enforcement(ctx: "ScanContext") -> CheckResult:
    """WEB-005: Verify unauthenticated requests to the protected profile are denied."""
    resource = ctx.config.paths.profile_path
    secrets = ctx.config.secrets()

    try:
        resp = ctx.public_client.get(resource, follow_redirects=False)
    except SafeHttpError as exc:
        return CheckResult(
            check_id="WEB-005",
            title="Authentication enforcement",
            resource=resource,
            auth_context="public",
            status="error",
            evidence="",
            explanation=redact_text(f"Failed to fetch {resource}: {exc}", secrets),
            remediation="",
        )

    if resp.status_code == 404:
        return CheckResult(
            check_id="WEB-005",
            title="Authentication enforcement",
            resource=resource,
            auth_context="public",
            status="error",
            evidence="HTTP 404",
            explanation=f"Resource '{resource}' was not found (HTTP 404); coverage gap recorded.",
            remediation="",
        )

    if resp.status_code in (401, 403):
        return CheckResult(
            check_id="WEB-005",
            title="Authentication enforcement",
            resource=resource,
            auth_context="public",
            status="pass",
            evidence=f"HTTP {resp.status_code}; unauthenticated request denied",
            explanation="Unauthenticated request to the protected resource was properly denied.",
            remediation="",
        )

    if resp.status_code in (301, 302, 303, 307, 308) and resp.location:
        # Inspect redirect target without following off-origin.
        loc = resp.location.strip()
        try:
            resolved = ctx.public_client.resolve_and_assert_origin(loc, base_url=resp.url)
            dest_path = urlsplit(resolved).path
        except SafeHttpError:
            return CheckResult(
                check_id="WEB-005",
                title="Authentication enforcement",
                resource=resource,
                auth_context="public",
                status="error",
                evidence=redact_text(f"HTTP {resp.status_code}; blocked cross-origin redirect", secrets),
                explanation=(
                    f"Unauthenticated request redirected outside authorized origin; redirect blocked."
                ),
                remediation="",
            )

        if _normalize_path_for_compare(dest_path) == _normalize_path_for_compare(
            ctx.config.paths.login_path
        ):
            return CheckResult(
                check_id="WEB-005",
                title="Authentication enforcement",
                resource=resource,
                auth_context="public",
                status="pass",
                evidence=f"HTTP {resp.status_code}; redirected to {dest_path}",
                explanation="Unauthenticated request redirected to the configured login path without disclosing protected data.",
                remediation="",
            )

        return CheckResult(
            check_id="WEB-005",
            title="Authentication enforcement",
            resource=resource,
            auth_context="public",
            status="inconclusive",
            evidence=redact_text(f"HTTP {resp.status_code}; redirected to {dest_path}", secrets),
            explanation=(
                f"Unauthenticated request redirected to '{dest_path}' instead of the configured "
                f"login path '{ctx.config.paths.login_path}', so denial could not be confirmed."
            ),
            remediation="",
        )

    if resp.status_code == 200:
        exposed, reason = _matches_indicator(
            resp.text,
            ctx.config.indicators.profile_json_key,
            ctx.config.indicators.profile_indicator,
        )
        if exposed:
            return CheckResult(
                check_id="WEB-005",
                title="Authentication enforcement",
                resource=resource,
                auth_context="public",
                status="fail",
                evidence=f"HTTP 200; protected profile exposed ({reason})",
                explanation=(
                    "An unauthenticated request received HTTP 200 containing the protected "
                    "synthetic profile data."
                ),
                remediation=(
                    "Enforce server-side authentication on the protected resource and return "
                    "HTTP 401/403 (or redirect to the login page) for unauthenticated requests."
                ),
                severity="high",
                rationale=(
                    "Unauthenticated access to a protected user profile directly exposes "
                    "private data without verifying caller identity."
                ),
            )
        return CheckResult(
            check_id="WEB-005",
            title="Authentication enforcement",
            resource=resource,
            auth_context="public",
            status="inconclusive",
            evidence="HTTP 200; neither explicit denial nor protected profile marker observed",
            explanation=(
                "Response returned HTTP 200 without matching the protected profile indicator "
                "or an explicit authentication denial; outcome cannot be conclusively determined."
            ),
            remediation="",
        )

    return CheckResult(
        check_id="WEB-005",
        title="Authentication enforcement",
        resource=resource,
        auth_context="public",
        status="inconclusive",
        evidence=f"HTTP {resp.status_code}",
        explanation=(
            f"Unexpected status HTTP {resp.status_code} did not conclusively establish "
            "denial or exposure."
        ),
        remediation="",
    )


def check_web_008_diagnostic_disclosure(ctx: "ScanContext") -> CheckResult:
    """WEB-008: Check diagnostics endpoint for debug_trace field (HTTP 500 alone passes)."""
    resource = ctx.config.paths.diagnostics_path
    field_name = ctx.config.indicators.diagnostic_field
    secrets = ctx.config.secrets()

    try:
        resp = ctx.public_client.get(resource, follow_redirects=True)
    except SafeHttpError as exc:
        return CheckResult(
            check_id="WEB-008",
            title="Diagnostic disclosure",
            resource=resource,
            auth_context="public",
            status="error",
            evidence="",
            explanation=redact_text(f"Failed to fetch {resource}: {exc}", secrets),
            remediation="",
        )

    if resp.status_code == 404:
        return CheckResult(
            check_id="WEB-008",
            title="Diagnostic disclosure",
            resource=resource,
            auth_context="public",
            status="error",
            evidence="HTTP 404",
            explanation=f"Resource '{resource}' was not found (HTTP 404); coverage gap recorded.",
            remediation="",
        )

    body = resp.text
    parsed_json: Any | None = None
    try:
        parsed_json = json.loads(body)
    except (ValueError, TypeError):
        parsed_json = None

    if parsed_json is not None:
        found, value = _contains_json_key_recursive(parsed_json, field_name)
        if found:
            val_desc = "empty/null" if value in (None, "") else f"len={len(str(value))}"
            return CheckResult(
                check_id="WEB-008",
                title="Diagnostic disclosure",
                resource=resource,
                auth_context="public",
                status="fail",
                evidence=f"HTTP {resp.status_code}; JSON field '{field_name}' present ({val_desc}, value omitted)",
                explanation=(
                    f"Response exposed the diagnostic field '{field_name}' in JSON output. "
                    "Full diagnostic content is omitted from this report."
                ),
                remediation=(
                    "Use a global exception handler that logs diagnostic traces strictly "
                    "server-side and returns a generic client error (e.g., RFC 9457 Problem "
                    "Details without trace fields)."
                ),
                severity="medium",
                rationale=(
                    "Exposing debug traces leaks internal implementation details that assist "
                    "attackers with reconnaissance and exploit chaining."
                ),
            )
        return CheckResult(
            check_id="WEB-008",
            title="Diagnostic disclosure",
            resource=resource,
            auth_context="public",
            status="pass",
            evidence=f"HTTP {resp.status_code}; generic JSON response without '{field_name}'",
            explanation=(
                f"Response did not expose '{field_name}'. HTTP 500 alone does not establish "
                "diagnostic disclosure when only a generic error is returned."
            ),
            remediation="",
        )

    # Non-JSON response fallback (WSTG 4.8.1: errors may appear in HTML or text bodies).
    # Match structured key/value or tag patterns to avoid false positives on generic prose
    # (e.g., "debug_trace is disabled").
    pattern = re.compile(
        rf'(?:["\']?{re.escape(field_name)}["\']?\s*[:=]|<{re.escape(field_name)}[\s>/])',
        re.IGNORECASE,
    )
    if pattern.search(body):
        return CheckResult(
            check_id="WEB-008",
            title="Diagnostic disclosure",
            resource=resource,
            auth_context="public",
            status="fail",
            evidence=f"HTTP {resp.status_code}; text marker '{field_name}' present in non-JSON body",
            explanation=(
                f"Non-JSON response body contained the diagnostic marker '{field_name}'. "
                "Raw body content is omitted from this report."
            ),
            remediation=(
                "Suppress debug traces from all error pages and return a generic error "
                "response while logging diagnostics server-side."
            ),
            severity="medium",
            rationale=(
                "Exposing debug traces leaks internal implementation details that assist "
                "attackers with reconnaissance and exploit chaining."
            ),
        )

    return CheckResult(
        check_id="WEB-008",
        title="Diagnostic disclosure",
        resource=resource,
        auth_context="public",
        status="pass",
        evidence=f"HTTP {resp.status_code}; no '{field_name}' marker observed",
        explanation=(
            f"Response did not expose '{field_name}'. HTTP 500 alone does not establish "
            "diagnostic disclosure."
        ),
        remediation="",
    )
