"""Core scan orchestration engine with strict session isolation and fault tolerance."""

from __future__ import annotations

import logging
import uuid
from typing import Callable

import httpx

from .auth import authenticate_and_verify
from .checks import ScanContext, get_checks_for_mode
from .http_client import SafeHttpClient
from .models import (
    CheckResult,
    ScanConfig,
    ScanRecord,
    compute_final_scan_status,
    utc_now_iso,
)
from .parsers import parse_set_cookie
from .redaction import get_shared_redacting_filter, redact_text

logger = logging.getLogger("secops.scanner")


def _extract_session_secrets(ctx: ScanContext) -> tuple[str, ...]:
    """Collect active session token values (len >= 4) for dynamic redaction."""
    tokens: list[str] = []
    for sess in (ctx.analyst_session, ctx.admin_session):
        if sess is None:
            continue
        for raw_header in sess.raw_set_cookie_headers:
            parsed = parse_set_cookie(raw_header)
            if parsed is not None and len(parsed.value) >= 4:
                tokens.append(parsed.value)
    return tuple(dict.fromkeys(tokens))


class ScanEngine:
    """Executes configured web security checks against an authorized target origin."""

    def __init__(
        self,
        *,
        transport_factory: Callable[[str], httpx.BaseTransport | None] | None = None,
    ) -> None:
        # Optional transport factory enables deterministic MockTransport testing per role.
        self._transport_factory = transport_factory

    def _make_client(self, config: ScanConfig, role_name: str) -> SafeHttpClient:
        transport = self._transport_factory(role_name) if self._transport_factory else None
        return SafeHttpClient(
            config.target_origin,
            timeout_seconds=config.timeout_seconds,
            max_redirects=config.max_redirects,
            secrets=config.secrets(),
            transport=transport,
        )

    def run(self, config: ScanConfig, *, scan_id: str | None = None) -> ScanRecord:
        """Execute a scan synchronously and return the finalized canonical ScanRecord."""
        resolved_scan_id = scan_id or str(uuid.uuid4())
        secrets = config.secrets()
        redaction_filter = get_shared_redacting_filter(("secops.scanner", "httpx"))

        record = ScanRecord(
            scan_id=resolved_scan_id,
            target_origin=config.target_origin,
            mode=config.mode,
            status="running",
            config_summary=config.to_safe_dict(),
        )

        public_client: SafeHttpClient | None = None
        analyst_client: SafeHttpClient | None = None
        admin_client: SafeHttpClient | None = None

        with redaction_filter.scoped_secrets(secrets):
            logger.info(
                "Starting scan %s (mode=%s, target=%s)",
                resolved_scan_id,
                config.mode,
                config.target_origin,
            )

            try:
                public_client = self._make_client(config, "public")
                ctx = ScanContext(config=config, public_client=public_client)

                if config.mode == "full":
                    analyst_client = self._make_client(config, "analyst")
                    admin_client = self._make_client(config, "admin")
                    ctx.analyst_client = analyst_client
                    ctx.admin_client = admin_client

                    ctx.analyst_session = authenticate_and_verify(
                        analyst_client,
                        config,
                        auth_context="analyst",
                        username=config.auth.analyst_username,
                        password=config.auth.analyst_password,
                        expected_role=config.auth.analyst_role,
                    )
                    ctx.admin_session = authenticate_and_verify(
                        admin_client,
                        config,
                        auth_context="admin",
                        username=config.auth.admin_username,
                        password=config.auth.admin_password,
                        expected_role=config.auth.admin_role,
                    )

                session_secrets = _extract_session_secrets(ctx)
                all_secrets = secrets + session_secrets
                specs = get_checks_for_mode(config.mode)
                results: list[CheckResult] = []
                with redaction_filter.scoped_secrets(session_secrets):
                    for spec in specs:
                        try:
                            result = spec.runner(ctx)
                        except Exception as exc:  # Fault isolation: preserve all other checks.
                            safe_err = redact_text(f"{type(exc).__name__}: {exc}", all_secrets)
                            logger.warning(
                                "Check %s encountered unexpected error during scan %s: %s",
                                spec.check_id,
                                resolved_scan_id,
                                safe_err,
                            )
                            result = CheckResult(
                                check_id=spec.check_id,
                                title=spec.title,
                                resource=spec.resource_getter(config),
                                auth_context=spec.auth_context,
                                status="error",
                                evidence="",
                                explanation=f"Unexpected technical error during check execution: {safe_err}",
                                remediation="",
                            )
                        # Defense-in-depth: scrub discovered live session tokens from every result field.
                        if session_secrets:
                            result = CheckResult(
                                check_id=result.check_id,
                                title=result.title,
                                resource=result.resource,
                                auth_context=result.auth_context,
                                status=result.status,
                                evidence=redact_text(result.evidence, session_secrets),
                                explanation=redact_text(result.explanation, session_secrets),
                                remediation=redact_text(result.remediation, session_secrets),
                                severity=result.severity,
                                rationale=(
                                    redact_text(result.rationale, session_secrets)
                                    if result.rationale is not None
                                    else None
                                ),
                            )
                        results.append(result)

                record.results = results
                record.status = compute_final_scan_status(results)
                record.completed_at = utc_now_iso()
                logger.info(
                    "Finished scan %s with status=%s summary=%s",
                    resolved_scan_id,
                    record.status,
                    record.summary_counts(),
                )
                return record
            except Exception as exc:
                safe_err = redact_text(f"{type(exc).__name__}: {exc}", secrets)
                record.errors.append(safe_err)
                record.status = "failed"
                record.completed_at = utc_now_iso()
                logger.error("Scan %s aborted with fatal error: %s", resolved_scan_id, safe_err)
                return record
            finally:
                for client in (public_client, analyst_client, admin_client):
                    if client is not None:
                        try:
                            client.close()
                        except Exception as exc:
                            logger.debug(
                                "Failed to close HTTP client for scan %s: %s",
                                resolved_scan_id,
                                type(exc).__name__,
                            )
