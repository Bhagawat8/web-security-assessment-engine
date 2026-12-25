"""Comprehensive unit tests for every security check WEB-001 through WEB-008."""

from __future__ import annotations

import json
import httpx

from scanner.engine import ScanEngine
from scanner.models import ScanConfig
from tests.conftest import make_lab_mock_transport


def _cfg(**overrides) -> ScanConfig:
    base = {
        "target_origin": "http://127.0.0.1:8081",
        "mode": "full",
        "analyst_username": "analyst",
        "analyst_password": "analyst-lab",
        "admin_username": "admin",
        "admin_password": "admin-lab",
    }
    base.update(overrides)
    return ScanConfig.from_dict(base)


def _results_by_id(record) -> dict[str, dict]:
    return {r["check_id"]: r for r in record.to_api_dict()["results"]}


def test_web_001_non_html_catalog_is_not_applicable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/catalog":
            return httpx.Response(
                200,
                headers=[
                    ("content-type", "application/json"),
                    ("x-content-type-options", "nosniff"),
                ],
                content=b'{"items": []}',
            )
        return httpx.Response(401, content=b'{"error":"auth"}')

    engine = ScanEngine(transport_factory=lambda _: httpx.MockTransport(handler))
    rec = engine.run(_cfg(mode="public"))
    res = _results_by_id(rec)
    assert res["WEB-001"]["status"] == "not_applicable"
    assert res["WEB-002"]["status"] == "pass"


def test_web_001_weak_csp_with_xfo_deny_fails() -> None:
    transport = make_lab_mock_transport(
        variant="secure",
        catalog_headers=[
            ("content-security-policy", "frame-ancestors *"),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
        ],
    )
    engine = ScanEngine(transport_factory=lambda _: transport)
    res = _results_by_id(engine.run(_cfg(mode="public")))
    assert res["WEB-001"]["status"] == "fail"
    assert res["WEB-001"]["severity"] == "medium"
    assert "rationale" in res["WEB-001"]


def test_web_002_missing_header_fails() -> None:
    transport = make_lab_mock_transport(
        variant="secure",
        catalog_headers=[("content-security-policy", "frame-ancestors 'none'")],
    )
    engine = ScanEngine(transport_factory=lambda _: transport)
    res = _results_by_id(engine.run(_cfg(mode="public")))
    assert res["WEB-002"]["status"] == "fail"
    assert res["WEB-002"]["evidence"] == "header absent"
    assert res["WEB-002"]["severity"] == "low"


def test_web_003_and_004_ignore_unrelated_cookies() -> None:
    # Unrelated cookie HAS HttpOnly & SameSite=Strict, while lab_session has neither!
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/login":
            return httpx.Response(
                200,
                headers=[
                    ("content-type", "application/json"),
                    ("set-cookie", "unrelated=1; Path=/; HttpOnly; SameSite=Strict"),
                    ("set-cookie", "lab_session=SECRET_TOK_123; Path=/"),
                ],
                content=json.dumps({"authenticated": True}).encode(),
            )
        if request.url.path == "/whoami":
            return httpx.Response(200, content=json.dumps({"role": "analyst"}).encode())
        return httpx.Response(404, content=b"{}")

    engine = ScanEngine(transport_factory=lambda _: httpx.MockTransport(handler))
    rec = engine.run(_cfg())
    res = _results_by_id(rec)
    assert res["WEB-003"]["status"] == "fail"
    assert res["WEB-004"]["status"] == "fail"
    assert "SECRET_TOK_123" not in json.dumps(rec.to_api_dict())


def test_web_004_samesite_none_fails_and_strict_passes() -> None:
    for val, expected in (("None", "fail"), ("Strict", "pass"), ("Lax", "pass")):
        def _make(samesite_val: str):
            def handler(request: httpx.Request) -> httpx.Response:
                if request.method == "POST" and request.url.path == "/login":
                    return httpx.Response(
                        200,
                        headers=[
                            ("set-cookie", f"lab_session=tok; Path=/; HttpOnly; SameSite={samesite_val}")
                        ],
                        content=json.dumps({"authenticated": True}).encode(),
                    )
                if request.url.path == "/whoami":
                    return httpx.Response(200, content=json.dumps({"role": "analyst"}).encode())
                return httpx.Response(200, content=b"{}")
            return httpx.MockTransport(handler)

        engine = ScanEngine(transport_factory=lambda _, v=val: _make(v))
        res = _results_by_id(engine.run(_cfg()))
        assert res["WEB-004"]["status"] == expected


def test_web_005_login_redirect_passes_and_exposed_fails_and_ambiguous_inconclusive() -> None:
    def redirect_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/private/profile":
            return httpx.Response(302, headers={"Location": "/login"})
        return httpx.Response(200, content=b"{}")

    res_redir = _results_by_id(
        ScanEngine(transport_factory=lambda _: httpx.MockTransport(redirect_handler)).run(_cfg(mode="public"))
    )
    assert res_redir["WEB-005"]["status"] == "pass"

    def exposed_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/private/profile":
            return httpx.Response(200, content=json.dumps({"profile": "Synthetic profile"}).encode())
        return httpx.Response(200, content=b"{}")

    res_exp = _results_by_id(
        ScanEngine(transport_factory=lambda _: httpx.MockTransport(exposed_handler)).run(_cfg(mode="public"))
    )
    assert res_exp["WEB-005"]["status"] == "fail"
    assert res_exp["WEB-005"]["severity"] == "high"

    def ambiguous_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/private/profile":
            return httpx.Response(200, content=b"<html>Welcome</html>")
        return httpx.Response(200, content=b"{}")

    res_amb = _results_by_id(
        ScanEngine(transport_factory=lambda _: httpx.MockTransport(ambiguous_handler)).run(_cfg(mode="public"))
    )
    assert res_amb["WEB-005"]["status"] == "inconclusive"


def test_web_006_admin_baseline_denied_is_inconclusive() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/login":
            body = request.content.decode()
            role = "admin" if "admin" in body else "analyst"
            return httpx.Response(
                200,
                headers=[("set-cookie", f"lab_session=tok-{role}; Path=/; HttpOnly; SameSite=Lax")],
                content=json.dumps({"authenticated": True}).encode(),
            )
        if request.url.path == "/whoami":
            cookie = request.headers.get("cookie", "")
            role = "admin" if "tok-admin" in cookie else "analyst"
            return httpx.Response(200, content=json.dumps({"role": role}).encode())
        if request.url.path == "/admin":
            return httpx.Response(403, content=json.dumps({"error": "denied"}).encode())
        return httpx.Response(200, content=b"{}")

    engine = ScanEngine(transport_factory=lambda _: httpx.MockTransport(handler))
    res = _results_by_id(engine.run(_cfg()))
    assert res["WEB-006"]["status"] == "inconclusive"


def test_web_007_private_and_no_cache_fail_while_no_store_passes() -> None:
    for cc, expected in (
        ("private", "fail"),
        ("no-cache", "fail"),
        ("public, max-age=60", "fail"),
        ("no-store", "pass"),
        ("no-cache, no-store, must-revalidate", "pass"),
    ):
        transport = make_lab_mock_transport(variant="secure", profile_cache_control=cc)
        res = _results_by_id(ScanEngine(transport_factory=lambda _, t=transport: t).run(_cfg()))
        assert res["WEB-007"]["status"] == expected, f"Expected {expected} for Cache-Control: {cc}"


def test_web_008_http_500_without_debug_trace_passes_and_http_200_with_trace_fails() -> None:
    safe_500 = make_lab_mock_transport(
        variant="secure", diagnostics_status=500, diagnostics_body={"error": "internal_error"}
    )
    res_safe = _results_by_id(ScanEngine(transport_factory=lambda _: safe_500).run(_cfg(mode="public")))
    assert res_safe["WEB-008"]["status"] == "pass"

    leak_200 = make_lab_mock_transport(
        variant="secure",
        diagnostics_status=200,
        diagnostics_body={"nested": {"debug_trace": "sensitive stack"}},
    )
    res_leak = _results_by_id(ScanEngine(transport_factory=lambda _: leak_200).run(_cfg(mode="public")))
    assert res_leak["WEB-008"]["status"] == "fail"
    assert "sensitive stack" not in res_leak["WEB-008"]["evidence"]

    html_leak = make_lab_mock_transport(
        variant="secure",
        diagnostics_status=500,
        diagnostics_body="<pre>debug_trace: line 42</pre>",
    )
    res_html = _results_by_id(ScanEngine(transport_factory=lambda _: html_leak).run(_cfg(mode="public")))
    assert res_html["WEB-008"]["status"] == "fail"

    benign_prose = make_lab_mock_transport(
        variant="secure",
        diagnostics_status=500,
        diagnostics_body="<p>Generic error. debug_trace is disabled on this server.</p>",
    )
    res_prose = _results_by_id(ScanEngine(transport_factory=lambda _: benign_prose).run(_cfg(mode="public")))
    assert res_prose["WEB-008"]["status"] == "pass"


def test_web_001_html_403_is_inconclusive_and_web_004_no_duplicate_samesite() -> None:
    def blocked_catalog(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/catalog":
            return httpx.Response(403, headers=[("content-type", "text/html")], content=b"<h1>Forbidden</h1>")
        return httpx.Response(401, content=b"{}")

    res_cat = _results_by_id(ScanEngine(transport_factory=lambda _: httpx.MockTransport(blocked_catalog)).run(_cfg(mode="public")))
    assert res_cat["WEB-001"]["status"] == "inconclusive"
    assert res_cat["WEB-002"]["status"] == "inconclusive"

    secure = make_lab_mock_transport(variant="secure")
    res_sec = _results_by_id(ScanEngine(transport_factory=lambda _: secure).run(_cfg()))
    assert res_sec["WEB-004"]["status"] == "pass"
    assert res_sec["WEB-004"]["evidence"].count("SameSite=") == 1


def test_web_005_trailing_slash_redirect_and_json_error_no_false_positive() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/private/profile":
            return httpx.Response(302, headers={"Location": "/login/"})
        return httpx.Response(200, content=b"{}")

    res_redir = _results_by_id(
        ScanEngine(transport_factory=lambda _: httpx.MockTransport(handler)).run(_cfg(mode="public"))
    )
    assert res_redir["WEB-005"]["status"] == "pass"

    def error_json_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/private/profile":
            return httpx.Response(
                200,
                headers=[("content-type", "application/json")],
                content=json.dumps(
                    {"error": "login_required", "message": "Synthetic profile requires authentication"}
                ).encode(),
            )
        return httpx.Response(200, content=b"{}")

    res_err = _results_by_id(
        ScanEngine(transport_factory=lambda _: httpx.MockTransport(error_json_handler)).run(_cfg(mode="public"))
    )
    assert res_err["WEB-005"]["status"] == "inconclusive"

    def falsy_json_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/private/profile":
            return httpx.Response(
                200,
                headers=[("content-type", "application/json")],
                content=json.dumps({"profile": False}).encode(),
            )
        return httpx.Response(200, content=b"{}")

    res_falsy = _results_by_id(
        ScanEngine(transport_factory=lambda _: httpx.MockTransport(falsy_json_handler)).run(_cfg(mode="public"))
    )
    assert res_falsy["WEB-005"]["status"] == "inconclusive"
