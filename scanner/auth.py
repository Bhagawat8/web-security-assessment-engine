"""Form-login execution and session verification helpers."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from .http_client import SafeHttpClient, SafeHttpError
from .models import AuthContext, ScanConfig


@dataclass(frozen=True)
class AuthenticatedSession:
    """Outcome of attempting to authenticate and verify a role session."""

    auth_context: AuthContext
    expected_role: str
    verified: bool
    reason: str
    login_status_code: int | None = None
    whoami_status_code: int | None = None
    observed_role: str | None = None
    # Raw Set-Cookie headers stay strictly in-memory for WEB-003/WEB-004 evaluation.
    raw_set_cookie_headers: tuple[str, ...] = ()
    error_occurred: bool = False


def _try_parse_json(body_text: str) -> Any | None:
    try:
        return json.loads(body_text)
    except (ValueError, TypeError):
        return None


def authenticate_and_verify(
    client: SafeHttpClient,
    config: ScanConfig,
    *,
    auth_context: AuthContext,
    username: str,
    password: str,
    expected_role: str,
) -> AuthenticatedSession:
    """Perform form login and confirm active session + expected role via whoami."""
    if not username or not password:
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=f"Missing {auth_context} credentials; authenticated checks cannot run.",
        )

    form_payload = {
        config.auth.username_field: username,
        config.auth.password_field: password,
    }

    try:
        login_resp = client.post_form(
            config.paths.login_path,
            form_payload,
            follow_redirects=True,
        )
    except SafeHttpError as exc:
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=f"Login request failed for {auth_context}: {exc}",
            error_occurred=True,
        )

    login_status = login_resp.status_code
    cookie_history = login_resp.set_cookie_history

    if login_status == 404:
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=f"Login endpoint '{config.paths.login_path}' returned HTTP 404.",
            login_status_code=login_status,
            error_occurred=True,
        )
    if login_status in (401, 403):
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=f"Login rejected for {auth_context} (HTTP {login_status}).",
            login_status_code=login_status,
        )
    if login_status >= 500:
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=f"Login endpoint returned server error (HTTP {login_status}).",
            login_status_code=login_status,
            error_occurred=True,
        )

    # Check optional JSON login indicator (e.g., lab.py returns HTTP 200 with authenticated=false).
    success_key = config.auth.login_success_key
    if success_key:
        parsed_login = _try_parse_json(login_resp.text)
        if isinstance(parsed_login, dict) and success_key in parsed_login:
            if parsed_login[success_key] is False:
                return AuthenticatedSession(
                    auth_context=auth_context,
                    expected_role=expected_role,
                    verified=False,
                    reason=(
                        f"Login rejected for {auth_context} "
                        f"(HTTP {login_status}, {success_key}=false)."
                    ),
                    login_status_code=login_status,
                )

    # Independently verify session state and role via the configured whoami endpoint.
    try:
        whoami_resp = client.get(config.paths.whoami_path, follow_redirects=True)
    except SafeHttpError as exc:
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=f"Session verification failed for {auth_context}: {exc}",
            login_status_code=login_status,
            raw_set_cookie_headers=cookie_history,
            error_occurred=True,
        )

    if whoami_resp.status_code == 404:
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=(
                f"Session verification endpoint '{config.paths.whoami_path}' not found "
                f"(HTTP 404); coverage gap recorded."
            ),
            login_status_code=login_status,
            whoami_status_code=whoami_resp.status_code,
            raw_set_cookie_headers=cookie_history,
            error_occurred=True,
        )

    if whoami_resp.status_code != 200:
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=(
                f"Session verification endpoint '{config.paths.whoami_path}' returned "
                f"HTTP {whoami_resp.status_code} for {auth_context}."
            ),
            login_status_code=login_status,
            whoami_status_code=whoami_resp.status_code,
            raw_set_cookie_headers=cookie_history,
        )

    role_key = config.auth.whoami_role_key
    parsed_whoami = _try_parse_json(whoami_resp.text)
    if not isinstance(parsed_whoami, dict) or role_key not in parsed_whoami:
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=(
                f"Session verification response did not contain JSON field '{role_key}'."
            ),
            login_status_code=login_status,
            whoami_status_code=whoami_resp.status_code,
            raw_set_cookie_headers=cookie_history,
        )

    observed_role = parsed_whoami[role_key]
    if not isinstance(observed_role, str) or observed_role != expected_role:
        return AuthenticatedSession(
            auth_context=auth_context,
            expected_role=expected_role,
            verified=False,
            reason=(
                f"Verified session role mismatch for {auth_context}: "
                f"expected '{expected_role}', observed '{observed_role}'."
            ),
            login_status_code=login_status,
            whoami_status_code=whoami_resp.status_code,
            observed_role=str(observed_role) if observed_role is not None else None,
            raw_set_cookie_headers=cookie_history,
        )

    return AuthenticatedSession(
        auth_context=auth_context,
        expected_role=expected_role,
        verified=True,
        reason="Login and session role verified.",
        login_status_code=login_status,
        whoami_status_code=whoami_resp.status_code,
        observed_role=observed_role,
        raw_set_cookie_headers=cookie_history,
    )
