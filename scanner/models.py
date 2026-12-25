"""Typed domain models, configuration validation, and canonical API serializers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import re
from typing import Any, Literal
from urllib.parse import urlsplit

ScanMode = Literal["public", "full"]
AuthContext = Literal["public", "analyst", "admin"]
CheckStatus = Literal["pass", "fail", "inconclusive", "error", "not_applicable"]
ScanStatus = Literal["running", "completed", "partial", "failed"]
Severity = Literal["critical", "high", "medium", "low"]

VALID_MODES: frozenset[str] = frozenset({"public", "full"})
VALID_AUTH_CONTEXTS: frozenset[str] = frozenset({"public", "analyst", "admin"})
VALID_CHECK_STATUSES: frozenset[str] = frozenset(
    {"pass", "fail", "inconclusive", "error", "not_applicable"}
)
VALID_SCAN_STATUSES: frozenset[str] = frozenset(
    {"running", "completed", "partial", "failed"}
)
VALID_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low"})

LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_SAFE_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$")
_SAFE_SCAN_ID_RE = re.compile(r"^[a-f0-9\-]{8,64}$")

DEFAULT_TIMEOUT_SECONDS = 5.0
MIN_TIMEOUT_SECONDS = 0.5
MAX_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_REDIRECTS = 5
MAX_ALLOWED_REDIRECTS = 10


class ValidationError(ValueError):
    """Raised when scan configuration input fails validation."""

    def __init__(self, field_errors: dict[str, str]) -> None:
        self.field_errors = dict(field_errors)
        summary = "; ".join(f"{k}: {v}" for k, v in self.field_errors.items())
        super().__init__(summary or "Invalid scan configuration")


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted as ISO-8601 with Z suffix."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def is_valid_scan_id(scan_id: str) -> bool:
    """Validate scan ID format before use in filenames or lookups."""
    return bool(isinstance(scan_id, str) and _SAFE_SCAN_ID_RE.fullmatch(scan_id))


def is_loopback_host(hostname: str) -> bool:
    """Return True when hostname resolves syntactically to a loopback host."""
    host = hostname.lower().strip("[]").rstrip(".")
    if host in LOOPBACK_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped.is_loopback
        return ip.is_loopback
    except ValueError:
        return False


def is_blocked_special_ip(hostname: str) -> bool:
    """Block cloud-metadata/link-local, unspecified, and multicast IP addresses."""
    host = hostname.lower().strip("[]").rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.is_link_local or ip.is_unspecified or ip.is_multicast
    except ValueError:
        return False


def is_private_network_ip(hostname: str) -> bool:
    """Return True for RFC 1918 / IPv6 ULA non-loopback private IP literals."""
    host = hostname.lower().strip("[]").rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.is_private and not ip.is_loopback
    except ValueError:
        return False


def origin_tuple(url: str) -> tuple[str, str, int]:
    """Return normalized (scheme, hostname, effective_port) tuple for a URL."""
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are not allowed")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError("URL must include a hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, hostname, port)


def format_origin(scheme: str, hostname: str, port: int) -> str:
    """Format an origin tuple back into a canonical origin string."""
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return f"{scheme}://{display_host}"
    return f"{scheme}://{display_host}:{port}"


def normalize_and_validate_origin(
    raw_origin: str,
    *,
    allow_non_loopback: bool = False,
    allow_private_networks: bool = False,
) -> str:
    """Validate and normalize target origin (scheme + host + optional port)."""
    if not isinstance(raw_origin, str) or not raw_origin.strip():
        raise ValueError("Target origin is required")
    candidate = raw_origin.strip()
    if _CONTROL_CHARS_RE.search(candidate):
        raise ValueError("Target origin contains invalid control characters")
    parsed = urlsplit(candidate)
    if parsed.path not in ("", "/"):
        raise ValueError("Target origin must not include a path (configure paths separately)")
    if parsed.query or parsed.fragment:
        raise ValueError("Target origin must not include query parameters or fragments")
    scheme, hostname, port = origin_tuple(candidate)
    if is_blocked_special_ip(hostname):
        raise ValueError(
            "Link-local, metadata (e.g. 169.254.169.254), unspecified (0.0.0.0), "
            "and multicast addresses are blocked."
        )
    if not allow_non_loopback and not is_loopback_host(hostname):
        raise ValueError(
            "Only loopback targets (127.0.0.1, localhost, ::1) are allowed by default. "
            "Set ALLOW_NON_LOOPBACK=true only for explicitly authorized non-loopback targets."
        )
    if allow_non_loopback and not allow_private_networks and is_private_network_ip(hostname):
        raise ValueError(
            "Private RFC 1918 / ULA addresses are blocked unless ALLOW_PRIVATE_NETWORKS=true "
            "is explicitly configured."
        )
    return format_origin(scheme, hostname.rstrip("."), port)


def normalize_resource_path(raw_path: str, field_name: str = "path") -> str:
    """Validate a relative resource path beginning with a single leading slash."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError(f"{field_name} is required")
    path = raw_path.strip()
    if _CONTROL_CHARS_RE.search(path):
        raise ValueError(f"{field_name} contains invalid control characters")
    if "\\" in path:
        raise ValueError(f"{field_name} must not contain backslashes")
    if not path.startswith("/"):
        raise ValueError(f"{field_name} must start with '/'")
    if path.startswith("//"):
        raise ValueError(f"{field_name} must not be a protocol-relative URL")
    parsed = urlsplit(path)
    if parsed.scheme or parsed.netloc:
        raise ValueError(f"{field_name} must be a relative path, not a full URL")
    if parsed.fragment:
        raise ValueError(f"{field_name} must not contain a fragment")
    return path


def _parse_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return default


def _parse_float(value: Any, default: float, field_name: str, lo: float, hi: float) -> float:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be a number, not a boolean")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be a number") from exc
    if parsed != parsed or parsed < lo or parsed > hi:  # NaN check included
        raise ValueError(f"{field_name} must be between {lo} and {hi}")
    return parsed


def _parse_int(value: Any, default: int, field_name: str, lo: int, hi: int) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be an integer, not a boolean")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer") from exc
    if parsed < lo or parsed > hi:
        raise ValueError(f"{field_name} must be between {lo} and {hi}")
    return parsed


@dataclass(frozen=True)
class ResourcePaths:
    """Configurable target paths matching the supplied lab defaults."""

    catalog_path: str = "/catalog"
    login_path: str = "/login"
    whoami_path: str = "/whoami"
    profile_path: str = "/private/profile"
    admin_path: str = "/admin"
    diagnostics_path: str = "/diagnostics"

    def to_dict(self) -> dict[str, str]:
        return {
            "catalog_path": self.catalog_path,
            "login_path": self.login_path,
            "whoami_path": self.whoami_path,
            "profile_path": self.profile_path,
            "admin_path": self.admin_path,
            "diagnostics_path": self.diagnostics_path,
        }


@dataclass(frozen=True)
class AuthSettings:
    """Configurable form-login and session verification settings."""

    username_field: str = "username"
    password_field: str = "password"
    session_cookie_name: str = "lab_session"
    login_success_key: str = "authenticated"
    whoami_role_key: str = "role"
    analyst_username: str = "analyst"
    analyst_password: str = ""
    analyst_role: str = "analyst"
    admin_username: str = "admin"
    admin_password: str = ""
    admin_role: str = "admin"

    def to_safe_dict(self) -> dict[str, str]:
        """Serialize auth settings WITHOUT any password fields."""
        return {
            "username_field": self.username_field,
            "password_field": self.password_field,
            "session_cookie_name": self.session_cookie_name,
            "login_success_key": self.login_success_key,
            "whoami_role_key": self.whoami_role_key,
            "analyst_username": self.analyst_username,
            "analyst_role": self.analyst_role,
            "admin_username": self.admin_username,
            "admin_role": self.admin_role,
        }


@dataclass(frozen=True)
class CheckIndicators:
    """Configurable body indicators so alternate lab responses work cleanly."""

    profile_indicator: str = "Synthetic profile"
    profile_json_key: str = "profile"
    admin_indicator: str = "Synthetic restricted record"
    admin_json_key: str = "admin_record"
    diagnostic_field: str = "debug_trace"

    def to_dict(self) -> dict[str, str]:
        return {
            "profile_indicator": self.profile_indicator,
            "profile_json_key": self.profile_json_key,
            "admin_indicator": self.admin_indicator,
            "admin_json_key": self.admin_json_key,
            "diagnostic_field": self.diagnostic_field,
        }


@dataclass(frozen=True)
class ScanConfig:
    """Validated immutable configuration for a single security scan run."""

    target_origin: str = "http://127.0.0.1:8081"
    mode: ScanMode = "full"
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    paths: ResourcePaths = field(default_factory=ResourcePaths)
    auth: AuthSettings = field(default_factory=AuthSettings)
    indicators: CheckIndicators = field(default_factory=CheckIndicators)
    allow_non_loopback: bool = False

    def secrets(self) -> tuple[str, ...]:
        """Return non-empty secret strings that must never be logged or exported."""
        found: list[str] = []
        for candidate in (self.auth.analyst_password, self.auth.admin_password):
            if candidate:
                found.append(candidate)
        return tuple(found)

    def to_safe_dict(self) -> dict[str, Any]:
        """Return config metadata with passwords completely stripped."""
        return {
            "target_origin": self.target_origin,
            "mode": self.mode,
            "timeout_seconds": self.timeout_seconds,
            "max_redirects": self.max_redirects,
            "paths": self.paths.to_dict(),
            "auth": self.auth.to_safe_dict(),
            "indicators": self.indicators.to_dict(),
        }

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        allow_non_loopback: bool = False,
        allow_private_networks: bool = False,
    ) -> "ScanConfig":
        """Build and validate a ScanConfig from a flat or nested dictionary."""
        if not isinstance(data, dict):
            raise ValidationError({"body": "Configuration payload must be a JSON object"})

        errors: dict[str, str] = {}

        # Origin
        raw_origin = data.get("target_origin", "http://127.0.0.1:8081")
        target_origin = ""
        try:
            target_origin = normalize_and_validate_origin(
                str(raw_origin) if raw_origin is not None else "",
                allow_non_loopback=allow_non_loopback,
                allow_private_networks=allow_private_networks,
            )
        except ValueError as exc:
            errors["target_origin"] = str(exc)

        # Mode
        raw_mode = str(data.get("mode", "full")).strip().lower()
        mode: ScanMode = "full"
        if raw_mode not in VALID_MODES:
            errors["mode"] = "Mode must be 'public' or 'full'"
        else:
            mode = raw_mode  # type: ignore[assignment]

        # Timeout & redirect cap
        timeout_seconds = DEFAULT_TIMEOUT_SECONDS
        try:
            timeout_seconds = _parse_float(
                data.get("timeout_seconds"),
                DEFAULT_TIMEOUT_SECONDS,
                "timeout_seconds",
                MIN_TIMEOUT_SECONDS,
                MAX_TIMEOUT_SECONDS,
            )
        except ValueError as exc:
            errors["timeout_seconds"] = str(exc)

        max_redirects = DEFAULT_MAX_REDIRECTS
        try:
            max_redirects = _parse_int(
                data.get("max_redirects"),
                DEFAULT_MAX_REDIRECTS,
                "max_redirects",
                0,
                MAX_ALLOWED_REDIRECTS,
            )
        except ValueError as exc:
            errors["max_redirects"] = str(exc)

        # Paths (accept nested "paths" dict OR flat keys; reject non-dict nested values)
        raw_paths_obj = data.get("paths")
        if raw_paths_obj is not None and not isinstance(raw_paths_obj, dict):
            errors["paths"] = "paths must be a JSON object"
            paths_src: dict[str, Any] = {}
        else:
            paths_src = raw_paths_obj or {}
        path_defaults = ResourcePaths()
        validated_paths: dict[str, str] = {}
        for attr in (
            "catalog_path",
            "login_path",
            "whoami_path",
            "profile_path",
            "admin_path",
            "diagnostics_path",
        ):
            raw_val = paths_src.get(attr, data.get(attr, getattr(path_defaults, attr)))
            try:
                validated_paths[attr] = normalize_resource_path(
                    str(raw_val) if raw_val is not None else "", attr
                )
            except ValueError as exc:
                errors[attr] = str(exc)

        # Auth settings (accept nested "auth" dict OR flat keys; reject non-dict nested values)
        raw_auth_obj = data.get("auth")
        if raw_auth_obj is not None and not isinstance(raw_auth_obj, dict):
            errors["auth"] = "auth must be a JSON object"
            auth_src: dict[str, Any] = {}
        else:
            auth_src = raw_auth_obj or {}
        auth_defaults = AuthSettings()

        def _get_auth_str(key: str, *, allow_empty: bool = False) -> str:
            val = auth_src.get(key, data.get(key, getattr(auth_defaults, key)))
            if val is None:
                return ""
            s = str(val)
            if allow_empty:
                return s
            return s.strip()

        username_field = _get_auth_str("username_field")
        password_field = _get_auth_str("password_field")
        session_cookie_name = _get_auth_str("session_cookie_name")
        login_success_key = _get_auth_str("login_success_key", allow_empty=True).strip()
        whoami_role_key = _get_auth_str("whoami_role_key")
        analyst_username = _get_auth_str("analyst_username", allow_empty=True).strip()
        analyst_password = _get_auth_str("analyst_password", allow_empty=True)
        analyst_role = _get_auth_str("analyst_role")
        admin_username = _get_auth_str("admin_username", allow_empty=True).strip()
        admin_password = _get_auth_str("admin_password", allow_empty=True)
        admin_role = _get_auth_str("admin_role")

        for fname, fval in (
            ("username_field", username_field),
            ("password_field", password_field),
            ("whoami_role_key", whoami_role_key),
        ):
            if not _SAFE_FIELD_NAME_RE.fullmatch(fval):
                errors[fname] = f"{fname} must be 1-64 characters (letters, digits, _, -, .)"

        if login_success_key and not _SAFE_FIELD_NAME_RE.fullmatch(login_success_key):
            errors["login_success_key"] = (
                "login_success_key must be empty or 1-64 valid characters"
            )

        if not _SAFE_COOKIE_NAME_RE.fullmatch(session_cookie_name):
            errors["session_cookie_name"] = "Invalid HTTP cookie name"

        for rname, rval in (("analyst_role", analyst_role), ("admin_role", admin_role)):
            if not rval or _CONTROL_CHARS_RE.search(rval):
                errors[rname] = f"{rname} must be a non-empty valid string"

        # Indicators (accept nested "indicators" dict OR flat keys; reject non-dict nested values)
        raw_ind_obj = data.get("indicators")
        if raw_ind_obj is not None and not isinstance(raw_ind_obj, dict):
            errors["indicators"] = "indicators must be a JSON object"
            ind_src: dict[str, Any] = {}
        else:
            ind_src = raw_ind_obj or {}
        ind_defaults = CheckIndicators()

        def _get_ind_str(key: str) -> str:
            val = ind_src.get(key, data.get(key, getattr(ind_defaults, key)))
            return "" if val is None else str(val).strip()

        profile_indicator = _get_ind_str("profile_indicator")
        profile_json_key = _get_ind_str("profile_json_key")
        admin_indicator = _get_ind_str("admin_indicator")
        admin_json_key = _get_ind_str("admin_json_key")
        diagnostic_field = _get_ind_str("diagnostic_field")

        if not diagnostic_field or _CONTROL_CHARS_RE.search(diagnostic_field):
            errors["diagnostic_field"] = "diagnostic_field must be non-empty"
        if not profile_indicator and not profile_json_key:
            errors["profile_indicator"] = "Provide profile_indicator or profile_json_key"
        if not admin_indicator and not admin_json_key:
            errors["admin_indicator"] = "Provide admin_indicator or admin_json_key"

        if errors:
            raise ValidationError(errors)

        return cls(
            target_origin=target_origin,
            mode=mode,
            timeout_seconds=timeout_seconds,
            max_redirects=max_redirects,
            paths=ResourcePaths(**validated_paths),
            auth=AuthSettings(
                username_field=username_field,
                password_field=password_field,
                session_cookie_name=session_cookie_name,
                login_success_key=login_success_key,
                whoami_role_key=whoami_role_key,
                analyst_username=analyst_username,
                analyst_password=analyst_password,
                analyst_role=analyst_role,
                admin_username=admin_username,
                admin_password=admin_password,
                admin_role=admin_role,
            ),
            indicators=CheckIndicators(
                profile_indicator=profile_indicator,
                profile_json_key=profile_json_key,
                admin_indicator=admin_indicator,
                admin_json_key=admin_json_key,
                diagnostic_field=diagnostic_field,
            ),
            allow_non_loopback=allow_non_loopback,
        )


@dataclass(frozen=True)
class CheckResult:
    """Canonical result for a single security check (WEB-001 to WEB-008)."""

    check_id: str
    title: str
    resource: str
    auth_context: AuthContext
    status: CheckStatus
    evidence: str
    explanation: str
    remediation: str = ""
    severity: Severity | None = None
    rationale: str | None = None

    def __post_init__(self) -> None:
        if self.auth_context not in VALID_AUTH_CONTEXTS:
            raise ValueError(f"Invalid auth_context: {self.auth_context!r}")
        if self.status not in VALID_CHECK_STATUSES:
            raise ValueError(f"Invalid check status: {self.status!r}")
        if self.status == "fail":
            if self.severity not in VALID_SEVERITIES:
                raise ValueError(
                    f"Failed check {self.check_id} must specify a valid severity"
                )
            if not self.rationale:
                raise ValueError(
                    f"Failed check {self.check_id} must specify a rationale"
                )

    def to_api_dict(self) -> dict[str, Any]:
        """Serialize to the canonical JSON API result schema."""
        payload: dict[str, Any] = {
            "check_id": self.check_id,
            "title": self.title,
            "resource": self.resource,
            "auth_context": self.auth_context,
            "status": self.status,
            "evidence": self.evidence if self.evidence is not None else "",
            "explanation": self.explanation,
            "remediation": self.remediation if self.remediation is not None else "",
        }
        if self.status == "fail":
            payload["severity"] = self.severity
            payload["rationale"] = self.rationale
        return payload


@dataclass
class ScanRecord:
    """Canonical record for a scan run (never stores passwords or session tokens)."""

    scan_id: str
    target_origin: str
    mode: ScanMode
    status: ScanStatus = "running"
    created_at: str = field(default_factory=utc_now_iso)
    completed_at: str | None = None
    results: list[CheckResult] = field(default_factory=list)
    config_summary: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def summary_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {
            "total": len(self.results),
            "pass": 0,
            "fail": 0,
            "inconclusive": 0,
            "error": 0,
            "not_applicable": 0,
        }
        for result in self.results:
            counts[result.status] = counts.get(result.status, 0) + 1
        return counts

    def sorted_results(self) -> list[CheckResult]:
        return sorted(self.results, key=lambda r: r.check_id)

    def to_api_dict(self) -> dict[str, Any]:
        """Serialize to the canonical GET /api/scans/{scan_id} JSON payload."""
        ordered = self.sorted_results()
        payload: dict[str, Any] = {
            "scan_id": self.scan_id,
            "status": self.status,
            "mode": self.mode,
            "target_origin": self.target_origin,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "summary": self.summary_counts(),
            "results": [item.to_api_dict() for item in ordered],
        }
        if self.errors:
            payload["errors"] = list(self.errors)
        return payload

    def to_summary_dict(self) -> dict[str, Any]:
        """Compact metadata for scan listing pages and API index."""
        return {
            "scan_id": self.scan_id,
            "status": self.status,
            "mode": self.mode,
            "target_origin": self.target_origin,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "summary": self.summary_counts(),
        }


def compute_final_scan_status(results: list[CheckResult]) -> ScanStatus:
    """Compute terminal scan status from individual check results.

    - completed: all requested checks concluded (pass, fail, or not_applicable).
                 Security failures still yield a completed scan.
    - partial:   at least one check concluded AND at least one check is
                 inconclusive or error.
    - failed:    no check reached pass/fail/not_applicable.
    """
    if not results:
        return "failed"
    conclusive = sum(
        1 for r in results if r.status in {"pass", "fail", "not_applicable"}
    )
    incomplete = sum(1 for r in results if r.status in {"inconclusive", "error"})
    if conclusive == 0:
        return "failed"
    if incomplete > 0:
        return "partial"
    return "completed"


def parse_bool_flag(value: Any, default: bool = False) -> bool:
    """Public helper for parsing boolean env/form flags."""
    return _parse_bool(value, default)
