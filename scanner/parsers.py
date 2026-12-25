"""Strict parsers for security-relevant HTTP headers and cookies."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import ipaddress
import re
from typing import Sequence

from .redaction import REDACTED

# Bare scheme or wildcard sources that allow effectively unrestricted framing.
_UNSAFE_FRAME_ANCESTORS: frozenset[str] = frozenset(
    {"*", "http:", "https:", "data:", "blob:", "filesystem:", "ws:", "wss:"}
)
_SCHEME_PREFIX_RE = re.compile(r"^https?://", re.IGNORECASE)
_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$")
_CONTROL_SPLIT_RE = re.compile(r"[\s]+")
# RFC 6265bis §5.6: CTLs excluding HTAB (%x09) reject the entire Set-Cookie header.
_COOKIE_CTL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_MAX_COOKIE_OCTETS = 4096


@dataclass(frozen=True)
class ParsedCookie:
    """Structured representation of a single Set-Cookie header."""

    name: str
    value: str
    httponly: bool
    secure: bool
    samesite: str | None
    samesite_occurrences: tuple[str, ...] = ()
    max_age: int | None = None
    expires_at: datetime | None = None
    attributes: tuple[str, ...] = field(default_factory=tuple)
    duplicate_attributes: tuple[str, ...] = ()

    def is_deletion(self, *, now: datetime | None = None) -> bool:
        """Return True if cookie is explicitly cleared via Max-Age <= 0 or past Expires.

        Per RFC 6265 §5.3, Max-Age takes precedence over Expires when both exist.
        """
        if self.max_age is not None:
            return self.max_age <= 0
        if self.expires_at is not None:
            ref = now or datetime.now(timezone.utc)
            return self.expires_at <= ref
        return False

    def redacted(self) -> str:
        """Return safe display string with the cookie value masked."""
        parts = [f"{self.name}={REDACTED}"]
        parts.extend(self.attributes)
        return "; ".join(parts)


@dataclass(frozen=True)
class FrameProtectionAnalysis:
    """Outcome of evaluating enforced CSP frame-ancestors and X-Frame-Options."""

    protected: bool
    mechanism: str  # "csp_frame_ancestors" | "x_frame_options" | "none"
    evidence: str
    summary: str
    csp_overrides_xfo: bool = False
    has_report_only_csp: bool = False
    has_conflicting_policies: bool = False


@dataclass(frozen=True)
class HeaderCheckAnalysis:
    """Generic analysis result for single-header checks."""

    passed: bool
    evidence: str
    summary: str


def parse_set_cookie(raw_header: str) -> ParsedCookie | None:
    """Parse one Set-Cookie header conservatively without losing attributes."""
    if not raw_header or "=" not in raw_header:
        return None
    if _COOKIE_CTL_RE.search(raw_header):
        return None
    segments = [seg.strip() for seg in raw_header.split(";")]
    name_value = segments[0]
    if "=" not in name_value:
        return None
    name, value = name_value.split("=", 1)
    name = name.strip()
    if not name:
        return None
    value = value.strip()
    if len(name.encode("utf-8", errors="ignore")) + len(value.encode("utf-8", errors="ignore")) > _MAX_COOKIE_OCTETS:
        return None

    httponly = False
    secure = False
    samesite_values: list[str] = []
    max_age: int | None = None
    expires_at: datetime | None = None
    attrs: list[str] = []
    seen_attr_keys: set[str] = set()
    dup_attr_keys: list[str] = []

    for seg in segments[1:]:
        if not seg:
            continue
        attrs.append(seg)
        if "=" in seg:
            attr_name, attr_val = seg.split("=", 1)
            key = attr_name.strip().lower()
            val = attr_val.strip()
        else:
            key = seg.strip().lower()
            val = ""

        if key in seen_attr_keys and key not in dup_attr_keys:
            dup_attr_keys.append(key)
        seen_attr_keys.add(key)

        if key == "httponly":
            httponly = True
        elif key == "secure":
            secure = True
        elif key == "samesite":
            samesite_values.append(val)
        elif key == "max-age":
            try:
                max_age = int(val)
            except ValueError:
                pass
        elif key == "expires" and val:
            try:
                dt = parsedate_to_datetime(val)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                expires_at = dt
            except (TypeError, ValueError):
                pass

    # If duplicate SameSite attributes appear, record all occurrences and use last.
    effective_samesite = samesite_values[-1] if samesite_values else None
    return ParsedCookie(
        name=name,
        value=value,
        httponly=httponly,
        secure=secure,
        samesite=effective_samesite,
        samesite_occurrences=tuple(samesite_values),
        max_age=max_age,
        expires_at=expires_at,
        attributes=tuple(attrs),
        duplicate_attributes=tuple(dup_attr_keys),
    )


def select_target_cookies(
    raw_set_cookie_headers: Sequence[str],
    cookie_name: str,
) -> list[ParsedCookie]:
    """Return all active (non-deletion) Set-Cookie entries matching cookie_name."""
    matches: list[ParsedCookie] = []
    for raw in raw_set_cookie_headers:
        parsed = parse_set_cookie(raw)
        if parsed is None:
            continue
        if parsed.name != cookie_name:
            continue
        if parsed.is_deletion():
            continue
        matches.append(parsed)
    return matches


def parse_csp_policies(header_values: Sequence[str]) -> list[dict[str, list[str]]]:
    """Parse one or more Content-Security-Policy headers into policy dicts.

    Per the CSP spec:
    - Multiple headers and comma-separated policies are evaluated independently.
    - Within a single policy, directive names are case-insensitive and the FIRST
      occurrence of a duplicate directive wins.
    """
    policies: list[dict[str, list[str]]] = []
    for raw_header in header_values:
        if not raw_header or not raw_header.strip():
            continue
        # Split comma-separated policies while keeping empty fragments out.
        for raw_policy in raw_header.split(","):
            policy_str = raw_policy.strip()
            if not policy_str:
                continue
            directives: dict[str, list[str]] = {}
            for raw_directive in policy_str.split(";"):
                directive = raw_directive.strip()
                if not directive:
                    continue
                tokens = _CONTROL_SPLIT_RE.split(directive)
                name = tokens[0].lower()
                if name in directives:
                    # First directive wins inside a single CSP policy.
                    continue
                directives[name] = [t for t in tokens[1:] if t]
            if directives:
                policies.append(directives)
    return policies


def _validate_csp_host_source(expr: str) -> tuple[bool, str]:
    """Strictly validate a CSP host-source expression (rejecting broad wildcards)."""
    remainder = _SCHEME_PREFIX_RE.sub("", expr, count=1)
    if "?" in remainder or "#" in remainder or "@" in remainder:
        return False, f"Unrecognized frame-ancestors source expression '{expr}'."

    authority = remainder.split("/", 1)[0]
    if not authority:
        return False, f"Unrecognized frame-ancestors source expression '{expr}'."

    host = authority
    port_str: str | None = None
    if authority.startswith("["):
        end_bracket = authority.find("]")
        if end_bracket == -1:
            return False, f"Invalid IPv6 host in frame-ancestors source '{expr}'."
        host = authority[1:end_bracket]
        after = authority[end_bracket + 1 :]
        if after:
            if not after.startswith(":"):
                return False, f"Invalid port syntax in frame-ancestors source '{expr}'."
            port_str = after[1:]
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False, f"Invalid IPv6 host in frame-ancestors source '{expr}'."
    else:
        if ":" in authority:
            if authority.count(":") > 1:
                return False, f"Invalid host/port in frame-ancestors source '{expr}'."
            host, port_str = authority.split(":", 1)

        host_lower = host.lower().rstrip(".")
        if not host_lower or host_lower in {"*", "*.*"}:
            return False, f"Overly broad frame-ancestors source '{expr}'."

        if host_lower.startswith("*."):
            suffix = host_lower[2:]
            if "*" in suffix or suffix.count(".") < 1:
                return (
                    False,
                    f"Overly broad wildcard host '{expr}' allows framing from an entire TLD or wildcard.",
                )
            labels = suffix.split(".")
            if not all(_DOMAIN_LABEL_RE.fullmatch(lbl) for lbl in labels):
                return False, f"Unrecognized frame-ancestors source expression '{expr}'."
        elif "*" in host_lower:
            return False, f"Overly broad wildcard host in frame-ancestors source '{expr}'."
        elif host_lower == "localhost":
            pass
        else:
            try:
                ipaddress.IPv4Address(host_lower)
            except ValueError:
                if host_lower.count(".") < 1:
                    return False, f"Unrecognized frame-ancestors source expression '{expr}'."
                labels = host_lower.split(".")
                if not all(_DOMAIN_LABEL_RE.fullmatch(lbl) for lbl in labels):
                    return False, f"Unrecognized frame-ancestors source expression '{expr}'."

    if port_str is not None and port_str != "*":
        if not port_str.isdigit():
            return False, f"Invalid port in frame-ancestors source '{expr}'."
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            return False, f"Port out of range in frame-ancestors source '{expr}'."

    return True, ""


def _is_restrictive_frame_ancestors(sources: Sequence[str]) -> tuple[bool, str]:
    """Evaluate a single enforced frame-ancestors source expression list."""
    if not sources:
        return False, "Empty frame-ancestors directive value is invalid/ambiguous."

    lowered = [s.lower() for s in sources]

    # Check for unrestricted wildcards or bare schemes first.
    for expr in lowered:
        if expr in _UNSAFE_FRAME_ANCESTORS:
            return False, f"Unrestricted frame-ancestors source '{expr}' allows arbitrary framing."
        if expr.startswith("'") and expr not in {"'none'", "'self'"}:
            return False, f"Unsupported frame-ancestors keyword '{expr}'."

    if "'none'" in lowered:
        if len(lowered) == 1:
            return True, "frame-ancestors 'none' blocks all framing."
        return (
            False,
            "frame-ancestors mixes 'none' with other sources, which browsers ignore.",
        )

    for expr in lowered:
        if expr == "'self'":
            continue
        valid, reason = _validate_csp_host_source(expr)
        if not valid:
            return False, reason

    return True, f"frame-ancestors restricts framing to: {' '.join(sources)}."


def analyze_framing_protection(
    csp_headers: Sequence[str],
    csp_report_only_headers: Sequence[str],
    xfo_headers: Sequence[str],
) -> FrameProtectionAnalysis:
    """Analyze framing protection obeying W3C CSP vs X-Frame-Options precedence.

    Key rule (W3C CSP3 / OWASP Clickjacking Defense Cheat Sheet):
      If ANY enforced Content-Security-Policy header defines `frame-ancestors`,
      browsers MUST ignore `X-Frame-Options`. Report-Only policies are NEVER
      enforced.
    """
    enforced_policies = parse_csp_policies(csp_headers)
    report_only_policies = parse_csp_policies(csp_report_only_headers)
    has_report_only_fa = any("frame-ancestors" in p for p in report_only_policies)

    fa_policies = [p["frame-ancestors"] for p in enforced_policies if "frame-ancestors" in p]
    clean_xfo = [h.strip() for h in xfo_headers if h and h.strip()]

    if fa_policies:
        evals = [_is_restrictive_frame_ancestors(sources) for sources in fa_policies]
        safe_count = sum(1 for ok, _ in evals if ok)
        unsafe_count = len(evals) - safe_count

        # Multiple enforced CSP headers are intersected by browsers: a frame must
        # pass EVERY policy. Report conflicting policies clearly.
        protected = safe_count > 0
        conflicting = safe_count > 0 and unsafe_count > 0

        fa_evidence_parts = [
            f"Content-Security-Policy: frame-ancestors {' '.join(s)}".rstrip()
            for s in fa_policies
        ]
        if clean_xfo:
            fa_evidence_parts.append(
                f"X-Frame-Options: {', '.join(clean_xfo)} (ignored by browsers due to enforced frame-ancestors)"
            )
        if has_report_only_fa:
            fa_evidence_parts.append(
                "Content-Security-Policy-Report-Only present (not enforced)"
            )

        if protected and not conflicting:
            summary = evals[0][1]
        elif protected and conflicting:
            summary = (
                "Multiple enforced frame-ancestors policies present with conflicting "
                "restrictions; browsers intersect enforced policies, though the weak "
                "policy should be removed."
            )
        else:
            reasons = list(dict.fromkeys(reason for _, reason in evals))
            summary = " ".join(reasons)
            if clean_xfo:
                summary += (
                    " X-Frame-Options does NOT rescue a weak enforced frame-ancestors "
                    "directive because CSP takes precedence."
                )

        return FrameProtectionAnalysis(
            protected=protected,
            mechanism="csp_frame_ancestors",
            evidence="; ".join(fa_evidence_parts),
            summary=summary,
            csp_overrides_xfo=bool(clean_xfo),
            has_report_only_csp=has_report_only_fa,
            has_conflicting_policies=conflicting,
        )

    # No enforced CSP frame-ancestors; evaluate X-Frame-Options fallback.
    if clean_xfo:
        # Comma-separated or multiple X-Frame-Options headers: normalize tokens.
        tokens: list[str] = []
        for val in clean_xfo:
            parts = [p.strip().upper() for p in val.split(",") if p.strip()]
            tokens.extend(parts)

        unique_tokens = set(tokens)
        ro_suffix = (
            "; Content-Security-Policy-Report-Only present (not enforced)"
            if has_report_only_fa
            else ""
        )
        evidence = f"X-Frame-Options: {', '.join(clean_xfo)}{ro_suffix}"

        if len(unique_tokens) > 1:
            return FrameProtectionAnalysis(
                protected=False,
                mechanism="x_frame_options",
                evidence=evidence,
                summary=(
                    "Conflicting or duplicate X-Frame-Options values observed; "
                    "browsers handle multiple values inconsistently."
                ),
                has_report_only_csp=has_report_only_fa,
                has_conflicting_policies=True,
            )

        token = next(iter(unique_tokens)) if unique_tokens else ""
        if token in {"DENY", "SAMEORIGIN"}:
            return FrameProtectionAnalysis(
                protected=True,
                mechanism="x_frame_options",
                evidence=evidence,
                summary=f"X-Frame-Options: {token} restricts framing.",
                has_report_only_csp=has_report_only_fa,
            )
        if token.startswith("ALLOW-FROM"):
            return FrameProtectionAnalysis(
                protected=False,
                mechanism="x_frame_options",
                evidence=evidence,
                summary=(
                    "X-Frame-Options ALLOW-FROM is obsolete, ignored by modern browsers, "
                    "and fails open. Use CSP frame-ancestors instead."
                ),
                has_report_only_csp=has_report_only_fa,
            )
        return FrameProtectionAnalysis(
            protected=False,
            mechanism="x_frame_options",
            evidence=evidence,
            summary=f"X-Frame-Options value '{token}' does not adequately restrict framing.",
            has_report_only_csp=has_report_only_fa,
        )

    evidence = "No enforced frame-ancestors or X-Frame-Options header present"
    if has_report_only_fa:
        evidence = (
            "No enforced framing header; only Content-Security-Policy-Report-Only "
            "frame-ancestors observed (not enforced)"
        )
    return FrameProtectionAnalysis(
        protected=False,
        mechanism="none",
        evidence=evidence,
        summary=(
            "Neither an enforced CSP frame-ancestors directive nor a valid "
            "X-Frame-Options header (DENY or SAMEORIGIN) was present."
        ),
        has_report_only_csp=has_report_only_fa,
    )


def analyze_content_type_options(headers: Sequence[str]) -> HeaderCheckAnalysis:
    """Verify X-Content-Type-Options is strictly 'nosniff'."""
    values = [h.strip() for h in headers if h and h.strip()]
    if not values:
        return HeaderCheckAnalysis(
            passed=False,
            evidence="header absent",
            summary="X-Content-Type-Options header is absent.",
        )

    normalized: list[str] = []
    for raw in values:
        normalized.extend(part.strip().lower() for part in raw.split(",") if part.strip())

    evidence = ", ".join(values)
    if normalized and all(tok == "nosniff" for tok in normalized):
        note = "Required header present"
        if len(normalized) > 1:
            note += " (duplicate nosniff values observed; deduplicate recommended)"
        return HeaderCheckAnalysis(passed=True, evidence=evidence, summary=note)

    return HeaderCheckAnalysis(
        passed=False,
        evidence=evidence,
        summary=f"Expected X-Content-Type-Options: nosniff, observed {evidence!r}.",
    )


def _split_quoted_comma(raw: str) -> list[str]:
    """Split a header value on commas outside double-quoted strings."""
    parts: list[str] = []
    current: list[str] = []
    in_quotes = False
    escaped = False
    for ch in raw:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            current.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
            continue
        if ch == "," and not in_quotes:
            token = "".join(current).strip()
            if token:
                parts.append(token)
            current = []
            continue
        current.append(ch)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def analyze_cache_control(headers: Sequence[str]) -> HeaderCheckAnalysis:
    """Verify Cache-Control includes a valid bare 'no-store' directive (RFC 9111).

    Rejects:
    - malformed arguments on no-store (e.g. no-store=false or no-store="foo")
    - must-understand combined with no-store (RFC 9111 §5.2.2.3 permits caches
      understanding the status code's caching semantics to ignore no-store)
    """
    values = [h.strip() for h in headers if h and h.strip()]
    if not values:
        return HeaderCheckAnalysis(
            passed=False,
            evidence="Cache-Control header absent",
            summary="Cache-Control header is absent on a sensitive authenticated response.",
        )

    evidence = ", ".join(values)
    directive_names: set[str] = set()
    bare_no_store = False
    malformed_no_store = False

    for raw in values:
        for token in _split_quoted_comma(raw):
            if "=" in token:
                raw_name, raw_arg = token.split("=", 1)
                name = raw_name.strip().lower()
                has_arg = True
                arg_val = raw_arg.strip()
            else:
                name = token.strip().lower()
                has_arg = False
                arg_val = ""
            if not name:
                continue
            directive_names.add(name)
            if name == "no-store":
                if has_arg:
                    malformed_no_store = True
                else:
                    bare_no_store = True

    if bare_no_store and "must-understand" in directive_names:
        return HeaderCheckAnalysis(
            passed=False,
            evidence=evidence,
            summary=(
                "Cache-Control combines 'must-understand' with 'no-store'; per RFC 9111 "
                "§5.2.2.3, supporting caches may ignore 'no-store' and store the response."
            ),
        )

    if bare_no_store and not malformed_no_store:
        return HeaderCheckAnalysis(
            passed=True,
            evidence=evidence,
            summary="Required Cache-Control: no-store directive is present.",
        )

    if malformed_no_store:
        return HeaderCheckAnalysis(
            passed=False,
            evidence=evidence,
            summary=(
                "Cache-Control 'no-store' must not carry an argument (RFC 9111 §5.2); "
                "caches may ignore malformed directives."
            ),
        )

    reasons: list[str] = []
    if "no-cache" in directive_names:
        reasons.append("'no-cache' still allows storage and only requires revalidation")
    if "private" in directive_names:
        reasons.append("'private' still permits user-specific browser cache storage")
    if "public" in directive_names:
        reasons.append("'public' permits shared proxy and browser caching")
    if "max-age" in directive_names:
        reasons.append("'max-age' does not prohibit cache storage")

    detail = "; ".join(reasons) if reasons else "required 'no-store' directive is missing"
    return HeaderCheckAnalysis(
        passed=False,
        evidence=evidence,
        summary=f"Cache-Control lacks 'no-store' ({detail}).",
    )
