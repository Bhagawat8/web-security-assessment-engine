"""Origin-enforcing, timeout-bounded HTTP client with safe redirect handling."""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import Mapping
from urllib.parse import urljoin, urlsplit

import httpx

from .models import origin_tuple
from .redaction import redact_text

DEFAULT_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB safety cap per response
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


class SafeHttpError(RuntimeError):
    """Base error for failed outbound requests."""


class OriginViolationError(SafeHttpError):
    """Raised when a request or redirect targets an unauthorized origin."""


class RedirectLimitError(SafeHttpError):
    """Raised when redirects exceed max_redirects or form a loop."""


@dataclass(frozen=True)
class HttpResponseData:
    """Immutable captured response snapshot (safe for repeated inspection)."""

    url: str
    status_code: int
    headers: httpx.Headers
    body_bytes: bytes
    redirect_chain: tuple[str, ...] = ()
    set_cookie_history: tuple[str, ...] = ()

    @property
    def text(self) -> str:
        return self.body_bytes.decode("utf-8", errors="replace")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")

    @property
    def location(self) -> str:
        return self.headers.get("location", "")

    def get_headers(self, name: str) -> list[str]:
        return list(self.headers.get_list(name))


class SafeHttpClient:
    """Isolated HTTP client pinned to a single authorized origin.

    Instantiate one SafeHttpClient per auth context (public, analyst, admin)
    so cookies are never shared across privilege levels.
    """

    def __init__(
        self,
        authorized_origin: str,
        *,
        timeout_seconds: float = 5.0,
        max_redirects: int = 5,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        secrets: tuple[str, ...] = (),
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.authorized_origin = authorized_origin.rstrip("/")
        self._origin_tuple = origin_tuple(self.authorized_origin)
        self.max_redirects = max_redirects
        self.max_body_bytes = max_body_bytes
        self.timeout_seconds = timeout_seconds
        self.total_timeout_seconds = max(timeout_seconds * 2.0, timeout_seconds)
        self._secrets = secrets

        timeout = httpx.Timeout(
            connect=min(timeout_seconds, 3.0),
            read=timeout_seconds,
            write=timeout_seconds,
            pool=timeout_seconds,
        )
        self._client = httpx.Client(
            follow_redirects=False,
            timeout=timeout,
            transport=transport,
            headers={"User-Agent": "SecOps-Assessment-Engine/1.0"},
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "SafeHttpClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def resolve_and_assert_origin(self, target: str, *, base_url: str | None = None) -> str:
        """Resolve URL against base_url/authorized_origin and enforce origin match."""
        anchor = base_url if base_url else self.authorized_origin
        resolved = urljoin(anchor, target)
        try:
            target_origin = origin_tuple(resolved)
        except ValueError as exc:
            raise OriginViolationError(f"Invalid target URL blocked: {exc}") from exc
        if target_origin != self._origin_tuple:
            parsed = urlsplit(resolved)
            blocked_desc = f"{parsed.scheme}://{parsed.netloc}"
            raise OriginViolationError(
                f"Blocked request to unauthorized origin '{blocked_desc}' "
                f"(authorized origin is '{self.authorized_origin}')."
            )
        return resolved

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        data: Mapping[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> HttpResponseData:
        """Execute an HTTP request enforcing authorized origin on every hop."""
        current_method = method.upper()
        current_url = self.resolve_and_assert_origin(path_or_url)
        current_data = data
        seen_urls: set[str] = set()
        redirect_chain: list[str] = []
        set_cookie_history: list[str] = []
        # Total monotonic wall-clock deadline protects against slow-loris / trickle bodies
        # that send 1 byte just before httpx's per-chunk read timeout resets.
        deadline = time.monotonic() + self.total_timeout_seconds

        for hop in range(self.max_redirects + 1):
            if time.monotonic() >= deadline:
                msg = redact_text(
                    f"Request timed out (exceeded total deadline) on {current_method} {urlsplit(current_url).path}",
                    self._secrets,
                )
                raise SafeHttpError(msg)
            # Defense-in-depth: re-assert origin immediately before every send.
            current_url = self.resolve_and_assert_origin(current_url)

            try:
                with self._client.stream(
                    current_method,
                    current_url,
                    data=current_data if current_method == "POST" else None,
                ) as response:
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in response.iter_bytes():
                        if time.monotonic() >= deadline:
                            msg = redact_text(
                                f"Request timed out (exceeded total deadline) on "
                                f"{current_method} {urlsplit(current_url).path}",
                                self._secrets,
                            )
                            raise SafeHttpError(msg)
                        if not chunk:
                            continue
                        remaining = self.max_body_bytes - total
                        if remaining <= 0:
                            break
                        chunks.append(chunk[:remaining])
                        total += min(len(chunk), remaining)
                    body_bytes = b"".join(chunks)
                    headers = httpx.Headers(response.headers.multi_items())
                    status_code = response.status_code
            except httpx.TimeoutException as exc:
                msg = redact_text(
                    f"Request timed out ({current_method} {urlsplit(current_url).path})",
                    self._secrets,
                )
                raise SafeHttpError(msg) from exc
            except httpx.RequestError as exc:
                err_name = type(exc).__name__
                msg = redact_text(
                    f"Request failed ({err_name}) on {current_method} {urlsplit(current_url).path}",
                    self._secrets,
                )
                raise SafeHttpError(msg) from exc

            # Preserve all Set-Cookie headers across hops for cookie security checks.
            set_cookie_history.extend(headers.get_list("set-cookie"))

            if not follow_redirects or status_code not in _REDIRECT_STATUS_CODES:
                return HttpResponseData(
                    url=current_url,
                    status_code=status_code,
                    headers=headers,
                    body_bytes=body_bytes,
                    redirect_chain=tuple(redirect_chain),
                    set_cookie_history=tuple(set_cookie_history),
                )

            location = headers.get("location", "").strip()
            if not location:
                return HttpResponseData(
                    url=current_url,
                    status_code=status_code,
                    headers=headers,
                    body_bytes=body_bytes,
                    redirect_chain=tuple(redirect_chain),
                    set_cookie_history=tuple(set_cookie_history),
                )

            if hop >= self.max_redirects:
                raise RedirectLimitError(
                    f"Exceeded maximum redirect limit ({self.max_redirects})."
                )

            seen_urls.add(current_url)
            next_url = self.resolve_and_assert_origin(location, base_url=current_url)
            if next_url in seen_urls:
                raise RedirectLimitError("Detected circular redirect loop.")

            redirect_chain.append(f"{status_code} -> {urlsplit(next_url).path or '/'}")
            current_url = next_url

            # Follow standard HTTP redirect semantics when transitioning from POST.
            if status_code in (301, 302, 303) and current_method == "POST":
                current_method = "GET"
                current_data = None

        raise RedirectLimitError(f"Exceeded maximum redirect limit ({self.max_redirects}).")

    def get(self, path: str, *, follow_redirects: bool = True) -> HttpResponseData:
        return self.request("GET", path, follow_redirects=follow_redirects)

    def post_form(
        self,
        path: str,
        form_data: Mapping[str, str],
        *,
        follow_redirects: bool = True,
    ) -> HttpResponseData:
        return self.request("POST", path, data=form_data, follow_redirects=follow_redirects)
