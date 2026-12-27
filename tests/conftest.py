"""Shared pytest fixtures including mock HTTP transports and live lab.py runners."""

from __future__ import annotations

import json
from pathlib import Path
import socket
import subprocess
import sys
import time
from typing import Callable
from urllib.parse import parse_qs

import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LAB_SCRIPT = PROJECT_ROOT / "lab.py"


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_port(port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"lab.py did not start listening on port {port} within {timeout}s")


@pytest.fixture(scope="session")
def live_lab_factory() -> Callable[[str], tuple[str, subprocess.Popen[str]]]:
    """Start unmodified lab.py instances on ephemeral loopback ports and clean up."""
    procs: list[subprocess.Popen[str]] = []

    def _start(variant: str) -> tuple[str, subprocess.Popen[str]]:
        port = find_free_port()
        proc = subprocess.Popen(
            [sys.executable, str(LAB_SCRIPT), "--variant", variant, "--port", str(port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        procs.append(proc)
        wait_for_port(port)
        return f"http://127.0.0.1:{port}", proc

    yield _start

    for proc in procs:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


@pytest.fixture(scope="session")
def lab_mixed_url(live_lab_factory) -> str:
    url, _ = live_lab_factory("mixed")
    return url


@pytest.fixture(scope="session")
def lab_secure_url(live_lab_factory) -> str:
    url, _ = live_lab_factory("secure")
    return url


def make_lab_mock_transport(
    *,
    variant: str = "secure",
    paths: dict[str, str] | None = None,
    username_field: str = "username",
    password_field: str = "password",
    cookie_name: str = "lab_session",
    extra_set_cookies: list[str] | None = None,
    catalog_headers: list[tuple[str, str]] | None = None,
    profile_cache_control: str | None = None,
    diagnostics_status: int = 500,
    diagnostics_body: dict | str | None = None,
    missing_paths: set[str] | None = None,
    timeout_paths: set[str] | None = None,
) -> httpx.MockTransport:
    """Create a deterministic MockTransport simulating configurable lab variants."""
    p = {
        "catalog": "/catalog",
        "login": "/login",
        "whoami": "/whoami",
        "profile": "/private/profile",
        "admin": "/admin",
        "diagnostics": "/diagnostics",
    }
    if paths:
        p.update(paths)
    mixed = variant == "mixed"
    sessions: dict[str, str] = {}
    missing = missing_paths or set()
    timeouts = timeout_paths or set()

    def _json_response(status: int, payload: dict, headers: list[tuple[str, str]] | None = None) -> httpx.Response:
        hdrs = [("content-type", "application/json")]
        if headers:
            hdrs.extend(headers)
        return httpx.Response(status, headers=hdrs, content=json.dumps(payload).encode())

    def _role_from_cookie(request: httpx.Request) -> str | None:
        raw_cookie = request.headers.get("cookie", "")
        for part in raw_cookie.split(";"):
            part = part.strip()
            if part.startswith(f"{cookie_name}="):
                tok = part.split("=", 1)[1]
                return sessions.get(tok)
        return None

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in timeouts:
            raise httpx.ReadTimeout("Simulated read timeout", request=request)
        if path in missing:
            return _json_response(404, {"error": "not_found"})

        if request.method == "POST" and path == p["login"]:
            form = parse_qs(request.content.decode("utf-8", errors="replace"))
            user = form.get(username_field, [""])[0]
            pw = form.get(password_field, [""])[0]
            if (user, pw) not in {("analyst", "analyst-lab"), ("admin", "admin-lab")}:
                return _json_response(200, {"authenticated": False})
            token = f"tok-{user}-secret-value-999"
            sessions[token] = user
            flags = "; Path=/; SameSite=Lax" + ("" if mixed else "; HttpOnly")
            hdrs = [("set-cookie", f"{cookie_name}={token}{flags}")]
            if extra_set_cookies:
                for extra in extra_set_cookies:
                    hdrs.append(("set-cookie", extra))
            return _json_response(200, {"authenticated": True}, hdrs)

        role = _role_from_cookie(request)
        if path == p["whoami"]:
            return _json_response(200 if role else 401, {"role": role})
        if path == p["catalog"]:
            hdrs = catalog_headers if catalog_headers is not None else [
                ("content-security-policy", "frame-ancestors 'none'"),
                ("x-content-type-options", "nosniff"),
            ]
            return httpx.Response(
                200,
                headers=[("content-type", "text/html; charset=utf-8"), *hdrs],
                content=b"<h1>Public catalog</h1>",
            )
        if path == p["profile"]:
            if not role:
                return _json_response(401, {"error": "authentication_required"})
            cc = profile_cache_control if profile_cache_control is not None else (
                "public, max-age=60" if mixed else "no-store"
            )
            hdrs = [("cache-control", cc)] if cc else []
            return _json_response(200, {"profile": "Synthetic profile"}, hdrs)
        if path == p["admin"]:
            if role != "admin" and not (mixed and role == "analyst"):
                return _json_response(403 if role else 401, {"error": "access_denied"})
            return _json_response(200, {"admin_record": "Synthetic restricted record"})
        if path == p["diagnostics"]:
            if diagnostics_body is not None:
                if isinstance(diagnostics_body, str):
                    return httpx.Response(
                        diagnostics_status,
                        headers=[("content-type", "text/html")],
                        content=diagnostics_body.encode(),
                    )
                return _json_response(diagnostics_status, diagnostics_body)
            if mixed:
                return _json_response(diagnostics_status, {"debug_trace": "Synthetic diagnostic trace"})
            return _json_response(diagnostics_status, {"error": "internal_error"})
        return _json_response(404, {"error": "not_found"})

    return httpx.MockTransport(handler)
