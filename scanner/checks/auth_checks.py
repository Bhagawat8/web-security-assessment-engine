"""Authenticated security checks: WEB-003, WEB-004, WEB-006, WEB-007."""

from __future__ import annotations

from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from ..http_client import SafeHttpError
from ..models import CheckResult
from ..parsers import analyze_cache_control, select_target_cookies
from ..redaction import redact_text
from .public_checks import _matches_indicator, _normalize_path_for_compare

if TYPE_CHECKING:
    from . import ScanContext


def _require_analyst_session(ctx: "ScanContext", check_id: str, title: str, resource: str) -> CheckResult | None:
    session = ctx.analyst_session
    if session is None or not session.verified or ctx.analyst_client is None:
        reason = session.reason if session is not None else "Analyst session was not initialized."
        return CheckResult(
            check_id=check_id,
            title=title,
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence="",
            explanation=redact_text(
                f"Prerequisite analyst login could not be verified: {reason}",
                ctx.config.secrets(),
            ),
            remediation="",
        )
    return None


def check_web_003_cookie_httponly(ctx: "ScanContext") -> CheckResult:
    """WEB-003: Verify the configured session cookie sets HttpOnly."""
    resource = ctx.config.paths.login_path
    cookie_name = ctx.config.auth.session_cookie_name
    secrets = ctx.config.secrets()

    missing = _require_analyst_session(ctx, "WEB-003", "Session cookie HttpOnly", resource)
    if missing is not None:
        return missing

    assert ctx.analyst_session is not None
    matches = select_target_cookies(ctx.analyst_session.raw_set_cookie_headers, cookie_name)
    if not matches:
        return CheckResult(
            check_id="WEB-003",
            title="Session cookie HttpOnly",
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence="",
            explanation=(
                f"Login verified via {ctx.config.paths.whoami_path}, but no active "
                f"Set-Cookie header for '{cookie_name}' was observed on the login response."
            ),
            remediation="",
        )

    # Check every active matching header; fail if any non-deletion session cookie lacks HttpOnly.
    weak = [c for c in matches if not c.httponly]
    target_cookie = weak[-1] if weak else matches[-1]
    evidence = redact_text(target_cookie.redacted(), secrets, max_length=300)
    limit_note = (
        "Limit: HttpOnly blocks JavaScript access via document.cookie, reducing session "
        "token theft, but does not prevent same-origin XSS from issuing authenticated requests."
    )

    if not weak:
        return CheckResult(
            check_id="WEB-003",
            title="Session cookie HttpOnly",
            resource=resource,
            auth_context="analyst",
            status="pass",
            evidence=evidence,
            explanation=(
                f"Configured session cookie '{cookie_name}' includes the HttpOnly attribute "
                f"(unrelated cookies ignored). {limit_note}"
            ),
            remediation="",
        )

    return CheckResult(
        check_id="WEB-003",
        title="Session cookie HttpOnly",
        resource=resource,
        auth_context="analyst",
        status="fail",
        evidence=evidence,
        explanation=(
            f"Configured session cookie '{cookie_name}' is missing the HttpOnly attribute "
            f"(unrelated cookies ignored). {limit_note}"
        ),
        remediation=(
            f"Add the 'HttpOnly' flag to the Set-Cookie header for '{cookie_name}'."
        ),
        severity="medium",
        rationale=(
            "Without HttpOnly, client-side JavaScript can read the session cookie via "
            "document.cookie, increasing session hijacking impact if an XSS flaw exists."
        ),
    )


def check_web_004_cookie_samesite(ctx: "ScanContext") -> CheckResult:
    """WEB-004: Verify session cookie explicitly declares SameSite=Lax or Strict."""
    resource = ctx.config.paths.login_path
    cookie_name = ctx.config.auth.session_cookie_name
    secrets = ctx.config.secrets()

    missing = _require_analyst_session(ctx, "WEB-004", "Session cookie SameSite", resource)
    if missing is not None:
        return missing

    assert ctx.analyst_session is not None
    matches = select_target_cookies(ctx.analyst_session.raw_set_cookie_headers, cookie_name)
    if not matches:
        return CheckResult(
            check_id="WEB-004",
            title="Session cookie SameSite",
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence="",
            explanation=(
                f"Login verified via {ctx.config.paths.whoami_path}, but no active "
                f"Set-Cookie header for '{cookie_name}' was observed on the login response."
            ),
            remediation="",
        )

    limit_note = (
        "Limits: SameSite=Lax still sends cookies on top-level cross-site safe GET "
        "navigations; SameSite is defense-in-depth and does not replace CSRF tokens; "
        "it does not isolate same-site cross-origin sibling subdomains or unauthenticated "
        "actions. When omitted, browsers may apply a 2-minute Lax+POST grace window "
        "(RFC 6265bis). Local HTTP is intentional here, so Secure and __Host-/__Secure- "
        "prefixes are outside required scope."
    )

    # Reject if any active matching cookie omits SameSite or sets an unsafe value.
    failing_reasons: list[tuple[str, str]] = []
    chosen = matches[-1]
    for cookie in matches:
        if cookie.samesite is None:
            chosen = cookie
            failing_reasons.append(("SameSite attribute absent", "explicit SameSite attribute is missing"))
        elif len(set(v.lower() for v in cookie.samesite_occurrences)) > 1:
            chosen = cookie
            failing_reasons.append(
                (
                    f"Conflicting SameSite values: {', '.join(cookie.samesite_occurrences)}",
                    "duplicate conflicting SameSite attributes observed",
                )
            )
        elif cookie.samesite.lower() not in {"lax", "strict"}:
            chosen = cookie
            val = cookie.samesite or "<empty>"
            extra = ""
            if val.lower() == "none" and not cookie.secure:
                extra = " (and lacks Secure)"
            failing_reasons.append(
                (f"SameSite={val}", f"SameSite={val}{extra} does not satisfy policy requiring Lax or Strict")
            )

    redacted_cookie = redact_text(chosen.redacted(), secrets, max_length=300)

    if not failing_reasons:
        observed_val = chosen.samesite or ""
        return CheckResult(
            check_id="WEB-004",
            title="Session cookie SameSite",
            resource=resource,
            auth_context="analyst",
            status="pass",
            evidence=redacted_cookie,
            explanation=(
                f"Configured session cookie '{cookie_name}' explicitly declares "
                f"SameSite={observed_val} (unrelated cookies ignored). {limit_note}"
            ),
            remediation="",
        )

    obs_label, reason = failing_reasons[0]
    return CheckResult(
        check_id="WEB-004",
        title="Session cookie SameSite",
        resource=resource,
        auth_context="analyst",
        status="fail",
        evidence=f"{obs_label}; {redacted_cookie}",
        explanation=(
            f"Configured session cookie '{cookie_name}' failed lab policy: {reason}. "
            f"Do not rely on varying browser defaults. {limit_note}"
        ),
        remediation=(
            f"Explicitly set 'SameSite=Lax' or 'SameSite=Strict' on '{cookie_name}' "
            "(prefer 'Strict' where UX allows). Pair with CSRF tokens for state-changing requests."
        ),
        severity="medium",
        rationale=(
            "Without an explicit SameSite=Lax or Strict attribute, cross-site requests "
            "may include the session cookie in browsers that default differently or when "
            "SameSite=None is used, weakening CSRF defenses."
        ),
    )


def check_web_006_role_enforcement(ctx: "ScanContext") -> CheckResult:
    """WEB-006: Verify admin can access /admin AND analyst is denied access."""
    resource = ctx.config.paths.admin_path
    secrets = ctx.config.secrets()

    admin_sess = ctx.admin_session
    analyst_sess = ctx.analyst_session

    if (
        admin_sess is None
        or not admin_sess.verified
        or ctx.admin_client is None
        or analyst_sess is None
        or not analyst_sess.verified
        or ctx.analyst_client is None
    ):
        reasons: list[str] = []
        if admin_sess is None or not admin_sess.verified:
            reasons.append(f"admin: {admin_sess.reason if admin_sess else 'not initialized'}")
        if analyst_sess is None or not analyst_sess.verified:
            reasons.append(f"analyst: {analyst_sess.reason if analyst_sess else 'not initialized'}")
        return CheckResult(
            check_id="WEB-006",
            title="Role enforcement",
            resource=resource,
            auth_context="admin",
            status="inconclusive",
            evidence="",
            explanation=redact_text(
                f"Both verified admin and analyst sessions are required ({'; '.join(reasons)}).",
                secrets,
            ),
            remediation="",
        )

    # Step 1: Verify the administrator baseline can access the synthetic restricted record.
    try:
        admin_resp = ctx.admin_client.get(resource, follow_redirects=False)
    except SafeHttpError as exc:
        return CheckResult(
            check_id="WEB-006",
            title="Role enforcement",
            resource=resource,
            auth_context="admin",
            status="error",
            evidence="",
            explanation=redact_text(f"Admin baseline request to {resource} failed: {exc}", secrets),
            remediation="",
        )

    if admin_resp.status_code == 404:
        return CheckResult(
            check_id="WEB-006",
            title="Role enforcement",
            resource=resource,
            auth_context="admin",
            status="error",
            evidence="admin=HTTP 404",
            explanation=f"Resource '{resource}' was not found (HTTP 404); coverage gap recorded.",
            remediation="",
        )

    admin_has_record, admin_match = _matches_indicator(
        admin_resp.text,
        ctx.config.indicators.admin_json_key,
        ctx.config.indicators.admin_indicator,
    )
    if admin_resp.status_code != 200 or not admin_has_record:
        return CheckResult(
            check_id="WEB-006",
            title="Role enforcement",
            resource=resource,
            auth_context="admin",
            status="inconclusive",
            evidence=f"admin=HTTP {admin_resp.status_code} (restricted record not verified)",
            explanation=(
                "Administrator baseline could not access the expected synthetic restricted "
                "record, so analyst denial cannot reliably prove role enforcement."
            ),
            remediation="",
        )

    # Step 2: Probe the same resource using the separate lower-privilege analyst session.
    try:
        analyst_resp = ctx.analyst_client.get(resource, follow_redirects=False)
    except SafeHttpError as exc:
        return CheckResult(
            check_id="WEB-006",
            title="Role enforcement",
            resource=resource,
            auth_context="admin",
            status="error",
            evidence=f"admin=HTTP 200 ({admin_match}); analyst=request error",
            explanation=redact_text(f"Analyst probe request to {resource} failed: {exc}", secrets),
            remediation="",
        )

    if analyst_resp.status_code in (401, 403):
        return CheckResult(
            check_id="WEB-006",
            title="Role enforcement",
            resource=resource,
            auth_context="admin",
            status="pass",
            evidence=f"admin=HTTP 200 ({admin_match}); analyst=HTTP {analyst_resp.status_code} (access denied)",
            explanation=(
                "Administrator accessed the restricted record while the separate analyst "
                "session was denied. Note: auth_context='admin' reflects the baseline role "
                "verified first alongside the lower-privilege analyst probe."
            ),
            remediation="",
        )

    if analyst_resp.status_code in (301, 302, 303, 307, 308) and analyst_resp.location:
        try:
            resolved = ctx.analyst_client.resolve_and_assert_origin(
                analyst_resp.location.strip(), base_url=analyst_resp.url
            )
            dest = urlsplit(resolved).path
        except SafeHttpError:
            return CheckResult(
                check_id="WEB-006",
                title="Role enforcement",
                resource=resource,
                auth_context="admin",
                status="error",
                evidence=f"admin=HTTP 200 ({admin_match}); analyst=blocked cross-origin redirect",
                explanation="Analyst probe redirected outside authorized origin; redirect blocked.",
                remediation="",
            )
        if _normalize_path_for_compare(dest) == _normalize_path_for_compare(
            ctx.config.paths.login_path
        ):
            return CheckResult(
                check_id="WEB-006",
                title="Role enforcement",
                resource=resource,
                auth_context="admin",
                status="pass",
                evidence=f"admin=HTTP 200 ({admin_match}); analyst=HTTP {analyst_resp.status_code} -> {dest}",
                explanation="Administrator accessed the restricted record while analyst was redirected to login.",
                remediation="",
            )

    if analyst_resp.status_code == 200:
        analyst_has_record, analyst_match = _matches_indicator(
            analyst_resp.text,
            ctx.config.indicators.admin_json_key,
            ctx.config.indicators.admin_indicator,
        )
        if analyst_has_record:
            return CheckResult(
                check_id="WEB-006",
                title="Role enforcement",
                resource=resource,
                auth_context="admin",
                status="fail",
                evidence=(
                    f"admin=HTTP 200 ({admin_match}); "
                    f"analyst=HTTP 200 ({analyst_match})"
                ),
                explanation=(
                    "Privilege escalation confirmed: both administrator and analyst sessions "
                    "received the administrator-only synthetic record. Note: auth_context='admin' "
                    "reflects the verified baseline role alongside the analyst probe."
                ),
                remediation=(
                    "Enforce server-side role-based access control (RBAC) requiring the "
                    "administrator role on this endpoint and return HTTP 403 for non-admin users."
                ),
                severity="high",
                rationale=(
                    "Missing role checks allow any lower-privileged authenticated account "
                    "to read or potentially modify administrator-only resources."
                ),
            )

    return CheckResult(
        check_id="WEB-006",
        title="Role enforcement",
        resource=resource,
        auth_context="admin",
        status="inconclusive",
        evidence=(
            f"admin=HTTP 200 ({admin_match}); "
            f"analyst=HTTP {analyst_resp.status_code} (ambiguous response)"
        ),
        explanation=(
            "Administrator accessed the record, but the analyst response neither denied "
            "access explicitly nor returned the restricted record indicator."
        ),
        remediation="",
    )


def check_web_007_sensitive_caching(ctx: "ScanContext") -> CheckResult:
    """WEB-007: Verify authenticated /private/profile sends Cache-Control: no-store."""
    resource = ctx.config.paths.profile_path
    secrets = ctx.config.secrets()

    missing = _require_analyst_session(ctx, "WEB-007", "Sensitive response caching", resource)
    if missing is not None:
        return missing

    assert ctx.analyst_client is not None
    try:
        resp = ctx.analyst_client.get(resource, follow_redirects=True)
    except SafeHttpError as exc:
        return CheckResult(
            check_id="WEB-007",
            title="Sensitive response caching",
            resource=resource,
            auth_context="analyst",
            status="error",
            evidence="",
            explanation=redact_text(f"Authenticated request to {resource} failed: {exc}", secrets),
            remediation="",
        )

    if resp.status_code == 404:
        return CheckResult(
            check_id="WEB-007",
            title="Sensitive response caching",
            resource=resource,
            auth_context="analyst",
            status="error",
            evidence="HTTP 404",
            explanation=f"Resource '{resource}' was not found (HTTP 404); coverage gap recorded.",
            remediation="",
        )

    if resp.status_code in (401, 403):
        return CheckResult(
            check_id="WEB-007",
            title="Sensitive response caching",
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code}",
            explanation=(
                f"Verified analyst session was unexpectedly denied access (HTTP {resp.status_code}) "
                f"to '{resource}'."
            ),
            remediation="",
        )

    if resp.status_code != 200:
        return CheckResult(
            check_id="WEB-007",
            title="Sensitive response caching",
            resource=resource,
            auth_context="analyst",
            status="inconclusive",
            evidence=f"HTTP {resp.status_code}",
            explanation=f"Unexpected HTTP {resp.status_code} response could not establish cache policy.",
            remediation="",
        )

    analysis = analyze_cache_control(resp.get_headers("cache-control"))
    safe_evidence = redact_text(analysis.evidence, secrets, max_length=300)
    limit_note = (
        "Limits: HTTP Cache-Control: no-store governs compliant HTTP caches only; it does "
        "not control the JavaScript Cache API (caches), BFCache/history navigation edge "
        "cases (RFC 9111 / MDN), or compromised endpoints. Public catalog pages are "
        "outside this check."
    )

    if analysis.passed:
        return CheckResult(
            check_id="WEB-007",
            title="Sensitive response caching",
            resource=resource,
            auth_context="analyst",
            status="pass",
            evidence=safe_evidence,
            explanation=f"{analysis.summary} {limit_note}",
            remediation="",
        )

    return CheckResult(
        check_id="WEB-007",
        title="Sensitive response caching",
        resource=resource,
        auth_context="analyst",
        status="fail",
        evidence=safe_evidence,
        explanation=f"{analysis.summary} {limit_note}",
        remediation=(
            "Set 'Cache-Control: no-store' on authenticated responses containing sensitive "
            "data. Do not substitute 'private' or 'no-cache' alone."
        ),
        severity="medium",
        rationale=(
            "Without Cache-Control: no-store, sensitive user data may be persisted in "
            "shared proxy caches or local browser caches and exposed to other users."
        ),
    )
