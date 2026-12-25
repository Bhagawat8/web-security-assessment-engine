"""Tests for form login and session verification behavior."""

from __future__ import annotations

import json
import httpx

from scanner.auth import authenticate_and_verify
from scanner.http_client import SafeHttpClient
from scanner.models import ScanConfig


def _config() -> ScanConfig:
    return ScanConfig.from_dict(
        {
            "target_origin": "http://127.0.0.1:8081",
            "analyst_username": "analyst",
            "analyst_password": "wrong-password",
        }
    )


def test_login_http_200_authenticated_false_rejected() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(200, content=json.dumps({"authenticated": False}).encode())
        raise AssertionError("whoami must not be called when authenticated=false")

    cfg = _config()
    with SafeHttpClient(cfg.target_origin, transport=httpx.MockTransport(handler)) as client:
        sess = authenticate_and_verify(
            client,
            cfg,
            auth_context="analyst",
            username="analyst",
            password="wrong-password",
            expected_role="analyst",
        )
    assert sess.verified is False
    assert "authenticated=false" in sess.reason


def test_login_missing_credentials() -> None:
    cfg = _config()
    with SafeHttpClient(cfg.target_origin, transport=httpx.MockTransport(lambda r: httpx.Response(200))) as client:
        sess = authenticate_and_verify(
            client,
            cfg,
            auth_context="analyst",
            username="analyst",
            password="",
            expected_role="analyst",
        )
    assert sess.verified is False
    assert "Missing" in sess.reason


def test_whoami_role_mismatch_fails_verification() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(
                200,
                headers=[("set-cookie", "lab_session=tok; Path=/; HttpOnly; SameSite=Lax")],
                content=json.dumps({"authenticated": True}).encode(),
            )
        return httpx.Response(200, content=json.dumps({"role": "analyst"}).encode())

    cfg = _config()
    with SafeHttpClient(cfg.target_origin, transport=httpx.MockTransport(handler)) as client:
        sess = authenticate_and_verify(
            client,
            cfg,
            auth_context="admin",
            username="admin",
            password="pw",
            expected_role="admin",
        )
    assert sess.verified is False
    assert "mismatch" in sess.reason.lower()


def test_whoami_401_fails_verification() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(200, content=json.dumps({"authenticated": True}).encode())
        return httpx.Response(401, content=json.dumps({"role": None}).encode())

    cfg = _config()
    with SafeHttpClient(cfg.target_origin, transport=httpx.MockTransport(handler)) as client:
        sess = authenticate_and_verify(
            client,
            cfg,
            auth_context="analyst",
            username="analyst",
            password="pw",
            expected_role="analyst",
        )
    assert sess.verified is False
    assert "401" in sess.reason


def test_whoami_404_sets_error_occurred_coverage_gap() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(200, content=json.dumps({"authenticated": True}).encode())
        return httpx.Response(404, content=json.dumps({"error": "not_found"}).encode())

    cfg = _config()
    with SafeHttpClient(cfg.target_origin, transport=httpx.MockTransport(handler)) as client:
        sess = authenticate_and_verify(
            client,
            cfg,
            auth_context="analyst",
            username="analyst",
            password="pw",
            expected_role="analyst",
        )
    assert sess.verified is False
    assert sess.error_occurred is True
    assert "404" in sess.reason
