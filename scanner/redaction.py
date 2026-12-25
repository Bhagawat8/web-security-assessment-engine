"""Secret redaction utilities and defense-in-depth logging filter."""

from __future__ import annotations

from contextlib import contextmanager
import logging
import re
import threading
from typing import Iterable, Iterator
from urllib.parse import quote, quote_plus

REDACTED = "<REDACTED>"
DEFAULT_MAX_TEXT_LENGTH = 1000

_SET_COOKIE_PAIR_RE = re.compile(r"^(\s*[^=;\s]+)\s*=\s*([^;]*)")
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization\s*:\s*)(?:bearer|basic|token|digest)?\s*[^\s,;]+"
)
_COOKIE_HEADER_KV_RE = re.compile(
    r"(?i)(\b(?:set-cookie|cookie)\s*:\s*)([^\r\n]+)"
)
_INLINE_COOKIE_PAIR_RE = re.compile(r"([^=;\s]+)=([^;\s]*)")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:password|passwd|pwd|token|access_token|id_token|jwt|"
    r"session|session_id|sid|csrf_token|api_key|apikey|secret|secret_key|"
    r"auth|bearer)=)([^&#\s\"]+)"
)


def redact_set_cookie_header(raw_header: str) -> str:
    """Mask the cookie value inside a Set-Cookie header while keeping attributes."""
    if not raw_header:
        return ""
    match = _SET_COOKIE_PAIR_RE.match(raw_header)
    if not match:
        return REDACTED
    name = match.group(1).strip()
    rest = raw_header[match.end() :]
    return f"{name}={REDACTED}{rest}"


def _redact_cookie_header_match(match: re.Match[str]) -> str:
    prefix = match.group(1)
    body = match.group(2)
    if prefix.lower().startswith("set-cookie"):
        return f"{prefix}{redact_set_cookie_header(body)}"
    # Cookie request header: mask every key=value pair
    masked = _INLINE_COOKIE_PAIR_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", body)
    return f"{prefix}{masked}"


def redact_text(
    text: str,
    secrets: Iterable[str] = (),
    *,
    max_length: int = DEFAULT_MAX_TEXT_LENGTH,
) -> str:
    """Scrub known secret literals and sensitive header values from text."""
    if not text:
        return ""
    cleaned = str(text)

    # Include URL-encoded variants and sort longest first so substrings never leak fragments.
    expanded_secrets: set[str] = set()
    for secret in secrets:
        if isinstance(secret, str) and secret:
            expanded_secrets.add(secret)
            expanded_secrets.add(quote(secret, safe=""))
            expanded_secrets.add(quote_plus(secret))
    for secret in sorted(expanded_secrets, key=len, reverse=True):
        if secret in cleaned:
            cleaned = cleaned.replace(secret, REDACTED)

    cleaned = _AUTH_HEADER_RE.sub(rf"\1{REDACTED}", cleaned)
    cleaned = _COOKIE_HEADER_KV_RE.sub(_redact_cookie_header_match, cleaned)
    cleaned = _QUERY_SECRET_RE.sub(rf"\1{REDACTED}", cleaned)

    if max_length > 0 and len(cleaned) > max_length:
        cleaned = f"{cleaned[:max_length]}... [truncated]"
    return cleaned


class SecretRedactingFilter(logging.Filter):
    """Thread-safe, reference-counted logging filter shared across concurrent scans."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self._refcounts: dict[str, int] = {}
        for secret in secrets:
            if secret:
                self._refcounts[secret] = self._refcounts.get(secret, 0) + 1

    def add_secrets(self, secrets: Iterable[str]) -> None:
        with self._lock:
            for secret in secrets:
                if secret:
                    self._refcounts[secret] = self._refcounts.get(secret, 0) + 1

    def remove_secrets(self, secrets: Iterable[str]) -> None:
        with self._lock:
            for secret in secrets:
                if secret and secret in self._refcounts:
                    next_count = self._refcounts[secret] - 1
                    if next_count <= 0:
                        del self._refcounts[secret]
                    else:
                        self._refcounts[secret] = next_count

    @contextmanager
    def scoped_secrets(self, secrets: Iterable[str]) -> Iterator[None]:
        secret_tuple = tuple(s for s in secrets if s)
        self.add_secrets(secret_tuple)
        try:
            yield
        finally:
            self.remove_secrets(secret_tuple)

    def _snapshot(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._refcounts.keys())

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = redact_text(rendered, self._snapshot(), max_length=2000)
            if redacted != rendered:
                record.msg = redacted
                record.args = ()
        except Exception:
            # Never break logging if formatting fails.
            record.msg = "[log message redacted due to formatting error]"
            record.args = ()
        return True


_INSTALL_LOCK = threading.Lock()
_SHARED_FILTER = SecretRedactingFilter()


def get_shared_redacting_filter(logger_names: Iterable[str] = ("secops.scanner", "httpx")) -> SecretRedactingFilter:
    """Install and return the singleton thread-safe filter on target loggers."""
    with _INSTALL_LOCK:
        for name in logger_names:
            target = logging.getLogger(name)
            if _SHARED_FILTER not in target.filters:
                target.addFilter(_SHARED_FILTER)
    return _SHARED_FILTER
