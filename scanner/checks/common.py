"""Shared helper utilities for security check modules (zero duplication)."""

from __future__ import annotations

from typing import Callable

from ..http_client import HttpResponseData, SafeHttpError
from ..models import AuthContext, CheckResult
from ..redaction import redact_text


def error_result(
    check_id: str,
    title: str,
    resource: str,
    auth_context: AuthContext,
    explanation: str,
    *,
    evidence: str = "",
) -> CheckResult:
    """Build a canonical 'error' CheckResult."""
    return CheckResult(
        check_id=check_id,
        title=title,
        resource=resource,
        auth_context=auth_context,
        status="error",
        evidence=evidence,
        explanation=explanation,
        remediation="",
    )


def fetch_or_error(
    fetcher: Callable[[str], HttpResponseData],
    *,
    check_id: str,
    title: str,
    resource: str,
    auth_context: AuthContext,
    secrets: tuple[str, ...],
    error_prefix: str = "Failed to fetch",
    treat_404_as_error: bool = True,
    treat_5xx_as_error: bool = False,
    not_found_evidence: str = "HTTP 404",
) -> tuple[HttpResponseData | None, CheckResult | None]:
    """Execute a fetch and map transport/404/5xx failures to canonical error results."""
    try:
        resp = fetcher(resource)
    except SafeHttpError as exc:
        return None, error_result(
            check_id,
            title,
            resource,
            auth_context,
            redact_text(f"{error_prefix} {resource}: {exc}", secrets),
        )

    if treat_404_as_error and resp.status_code == 404:
        return None, error_result(
            check_id,
            title,
            resource,
            auth_context,
            f"Resource '{resource}' was not found (HTTP 404); coverage gap recorded.",
            evidence=not_found_evidence,
        )

    if treat_5xx_as_error and resp.status_code >= 500:
        return None, error_result(
            check_id,
            title,
            resource,
            auth_context,
            f"Resource '{resource}' returned server error HTTP {resp.status_code}.",
            evidence=f"HTTP {resp.status_code}",
        )

    return resp, None
