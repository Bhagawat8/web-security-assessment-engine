"""Tests for SafeHttpClient origin enforcement, redirects, timeouts, and body caps."""

from __future__ import annotations

import httpx
import pytest

from scanner.http_client import OriginViolationError, RedirectLimitError, SafeHttpClient, SafeHttpError
from scanner.models import ScanConfig, ValidationError, normalize_and_validate_origin, normalize_resource_path


def test_origin_validation_rules() -> None:
    assert normalize_and_validate_origin("http://127.0.0.1:8081") == "http://127.0.0.1:8081"
    assert normalize_and_validate_origin("http://localhost:80/") == "http://localhost"
    with pytest.raises(ValueError):
        normalize_and_validate_origin("ftp://127.0.0.1:8081")
    with pytest.raises(ValueError):
        normalize_and_validate_origin("http://user:pass@127.0.0.1:8081")
    with pytest.raises(ValueError):
        normalize_and_validate_origin("http://127.0.0.1:8081/catalog")
    with pytest.raises(ValueError):
        normalize_and_validate_origin("https://example.com", allow_non_loopback=False)
    assert (
        normalize_and_validate_origin("https://example.com", allow_non_loopback=True)
        == "https://example.com"
    )


def test_resource_path_rejects_protocol_relative_and_urls() -> None:
    assert normalize_resource_path("/private/profile") == "/private/profile"
    for bad in ("//evil.example/x", "http://evil.example/x", "catalog", "/ok\r\nBad: 1"):
        with pytest.raises(ValueError):
            normalize_resource_path(bad)


def test_cross_origin_redirect_blocked_before_sending() -> None:
    called_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        called_urls.append(str(request.url))
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "http://evil.example/steal"})
        return httpx.Response(200, content=b"should never reach")

    with SafeHttpClient(
        "http://127.0.0.1:8081",
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(OriginViolationError):
            client.get("/start", follow_redirects=True)

    assert called_urls == ["http://127.0.0.1:8081/start"]


def test_different_port_redirect_is_blocked() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://127.0.0.1:9999/other"})

    with SafeHttpClient(
        "http://127.0.0.1:8081",
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(OriginViolationError):
            client.get("/start", follow_redirects=True)


def test_same_origin_redirect_followed_and_cookies_preserved() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(
                302,
                headers=[
                    ("Location", "/after"),
                    ("Set-Cookie", "lab_session=abc; Path=/; HttpOnly; SameSite=Lax"),
                ],
            )
        return httpx.Response(200, content=b"ok")

    with SafeHttpClient(
        "http://127.0.0.1:8081",
        transport=httpx.MockTransport(handler),
    ) as client:
        resp = client.post_form("/login", {"username": "a", "password": "b"})
        assert resp.status_code == 200
        assert resp.redirect_chain == ("302 -> /after",)
        assert any("lab_session=abc" in h for h in resp.set_cookie_history)


def test_redirect_loop_and_limit_errors() -> None:
    def loop_handler(request: httpx.Request) -> httpx.Response:
        nxt = "/b" if request.url.path == "/a" else "/a"
        return httpx.Response(302, headers={"Location": nxt})

    with SafeHttpClient(
        "http://127.0.0.1:8081",
        max_redirects=5,
        transport=httpx.MockTransport(loop_handler),
    ) as client:
        with pytest.raises(RedirectLimitError):
            client.get("/a")

    def chain_handler(request: httpx.Request) -> httpx.Response:
        idx = int(request.url.path.strip("/"))
        return httpx.Response(302, headers={"Location": f"/{idx + 1}"})

    with SafeHttpClient(
        "http://127.0.0.1:8081",
        max_redirects=2,
        transport=httpx.MockTransport(chain_handler),
    ) as client:
        with pytest.raises(RedirectLimitError):
            client.get("/0")


def test_timeout_and_body_size_cap() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    with SafeHttpClient(
        "http://127.0.0.1:8081",
        transport=httpx.MockTransport(timeout_handler),
    ) as client:
        with pytest.raises(SafeHttpError, match="timed out"):
            client.get("/slow")

    def big_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"A" * 5000)

    with SafeHttpClient(
        "http://127.0.0.1:8081",
        max_body_bytes=1024,
        transport=httpx.MockTransport(big_handler),
    ) as client:
        resp = client.get("/big")
        assert len(resp.body_bytes) == 1024


def test_scan_config_validation_rejects_bad_timeout_and_fields() -> None:
    with pytest.raises(ValidationError) as exc_info:
        ScanConfig.from_dict({"timeout_seconds": 999, "username_field": "bad field!"})
    assert "timeout_seconds" in exc_info.value.field_errors
    assert "username_field" in exc_info.value.field_errors

    with pytest.raises(ValidationError) as bool_exc:
        ScanConfig.from_dict({"max_redirects": True, "timeout_seconds": False})
    assert "max_redirects" in bool_exc.value.field_errors
    assert "timeout_seconds" in bool_exc.value.field_errors


def test_origin_trailing_dot_and_metadata_ip_rules() -> None:
    assert normalize_and_validate_origin("http://localhost.:8081") == "http://localhost:8081"
    for blocked in (
        "http://169.254.169.254",
        "http://0.0.0.0:8081",
        "http://[::ffff:169.254.169.254]",
    ):
        with pytest.raises(ValueError):
            normalize_and_validate_origin(blocked, allow_non_loopback=True)


def test_post_redirect_semantics_302_vs_307_308() -> None:
    seen: list[tuple[str, str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.content))
        if request.url.path == "/r302":
            return httpx.Response(302, headers={"Location": "/dest"})
        if request.url.path == "/r307":
            return httpx.Response(307, headers={"Location": "/dest"})
        if request.url.path == "/r308":
            return httpx.Response(308, headers={"Location": "/dest"})
        return httpx.Response(200, content=b"done")

    with SafeHttpClient(
        "http://127.0.0.1:8081",
        transport=httpx.MockTransport(handler),
    ) as client:
        client.post_form("/r302", {"k": "v"})
        client.post_form("/r307", {"k": "v"})
        client.post_form("/r308", {"k": "v"})

    assert seen[1] == ("GET", "/dest", b"")
    assert seen[3] == ("POST", "/dest", b"k=v")
    assert seen[5] == ("POST", "/dest", b"k=v")


def test_private_network_multicast_and_nested_non_dict_validation() -> None:
    with pytest.raises(ValueError):
        normalize_and_validate_origin("http://10.0.0.5:8080", allow_non_loopback=True, allow_private_networks=False)
    assert (
        normalize_and_validate_origin("http://10.0.0.5:8080", allow_non_loopback=True, allow_private_networks=True)
        == "http://10.0.0.5:8080"
    )
    with pytest.raises(ValueError):
        normalize_and_validate_origin("http://224.0.0.1", allow_non_loopback=True, allow_private_networks=True)

    with pytest.raises(ValidationError) as exc:
        ScanConfig.from_dict({"paths": "not-a-dict", "auth": 123, "indicators": []})
    assert "paths" in exc.value.field_errors
    assert "auth" in exc.value.field_errors
    assert "indicators" in exc.value.field_errors


def test_total_wall_clock_deadline_aborts_trickle_response() -> None:
    import time

    class TrickleStream(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(10):
                time.sleep(0.08)
                yield b"x"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=TrickleStream())

    with SafeHttpClient(
        "http://127.0.0.1:8081",
        timeout_seconds=0.1,
        transport=httpx.MockTransport(handler),
    ) as client:
        with pytest.raises(SafeHttpError, match="total deadline"):
            client.get("/trickle")
