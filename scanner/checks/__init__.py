"""Declarative registry for security checks WEB-001 through WEB-008."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from ..auth import AuthenticatedSession
from ..http_client import HttpResponseData, SafeHttpClient, SafeHttpError
from ..models import AuthContext, CheckResult, ScanConfig, ScanMode
from .auth_checks import (
    check_web_003_cookie_httponly,
    check_web_004_cookie_samesite,
    check_web_006_role_enforcement,
    check_web_007_sensitive_caching,
)
from .public_checks import (
    check_web_001_framing_protection,
    check_web_002_mime_sniffing,
    check_web_005_auth_enforcement,
    check_web_008_diagnostic_disclosure,
)


@dataclass
class ScanContext:
    """Per-scan execution context passed to each security check."""

    config: ScanConfig
    public_client: SafeHttpClient
    analyst_client: SafeHttpClient | None = None
    admin_client: SafeHttpClient | None = None
    analyst_session: AuthenticatedSession | None = None
    admin_session: AuthenticatedSession | None = None
    _response_cache: dict[str, tuple[HttpResponseData | None, SafeHttpError | None]] = field(
        default_factory=dict
    )

    def fetch_public_cached(self, path: str) -> HttpResponseData:
        """Fetch a public resource once per scan and reuse it across public checks."""
        if path in self._response_cache:
            resp, err = self._response_cache[path]
            if err is not None:
                raise err
            assert resp is not None
            return resp
        try:
            resp = self.public_client.get(path, follow_redirects=True)
        except SafeHttpError as exc:
            self._response_cache[path] = (None, exc)
            raise
        self._response_cache[path] = (resp, None)
        return resp


@dataclass(frozen=True)
class CheckSpec:
    """Declarative specification for one registered security check."""

    check_id: str
    title: str
    auth_context: AuthContext
    modes: frozenset[ScanMode]
    runner: Callable[[ScanContext], CheckResult]
    resource_getter: Callable[[ScanConfig], str]


CHECK_REGISTRY: tuple[CheckSpec, ...] = (
    CheckSpec(
        check_id="WEB-001",
        title="Framing protection",
        auth_context="public",
        modes=frozenset({"public", "full"}),
        runner=check_web_001_framing_protection,
        resource_getter=lambda cfg: cfg.paths.catalog_path,
    ),
    CheckSpec(
        check_id="WEB-002",
        title="MIME sniffing protection",
        auth_context="public",
        modes=frozenset({"public", "full"}),
        runner=check_web_002_mime_sniffing,
        resource_getter=lambda cfg: cfg.paths.catalog_path,
    ),
    CheckSpec(
        check_id="WEB-003",
        title="Session cookie HttpOnly",
        auth_context="analyst",
        modes=frozenset({"full"}),
        runner=check_web_003_cookie_httponly,
        resource_getter=lambda cfg: cfg.paths.login_path,
    ),
    CheckSpec(
        check_id="WEB-004",
        title="Session cookie SameSite",
        auth_context="analyst",
        modes=frozenset({"full"}),
        runner=check_web_004_cookie_samesite,
        resource_getter=lambda cfg: cfg.paths.login_path,
    ),
    CheckSpec(
        check_id="WEB-005",
        title="Authentication enforcement",
        auth_context="public",
        modes=frozenset({"public", "full"}),
        runner=check_web_005_auth_enforcement,
        resource_getter=lambda cfg: cfg.paths.profile_path,
    ),
    CheckSpec(
        check_id="WEB-006",
        title="Role enforcement",
        auth_context="admin",
        modes=frozenset({"full"}),
        runner=check_web_006_role_enforcement,
        resource_getter=lambda cfg: cfg.paths.admin_path,
    ),
    CheckSpec(
        check_id="WEB-007",
        title="Sensitive response caching",
        auth_context="analyst",
        modes=frozenset({"full"}),
        runner=check_web_007_sensitive_caching,
        resource_getter=lambda cfg: cfg.paths.profile_path,
    ),
    CheckSpec(
        check_id="WEB-008",
        title="Diagnostic disclosure",
        auth_context="public",
        modes=frozenset({"public", "full"}),
        runner=check_web_008_diagnostic_disclosure,
        resource_getter=lambda cfg: cfg.paths.diagnostics_path,
    ),
)


def get_checks_for_mode(mode: ScanMode) -> list[CheckSpec]:
    """Return ordered list of checks applicable to the requested scan mode."""
    return [spec for spec in CHECK_REGISTRY if mode in spec.modes]
