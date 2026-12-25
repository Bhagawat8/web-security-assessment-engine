"""Tests for ScanEngine orchestration, modes, fault isolation, and configurability."""

from __future__ import annotations

import httpx

from scanner.engine import ScanEngine
from scanner.models import ScanConfig
from tests.conftest import make_lab_mock_transport


def test_public_mode_runs_only_four_checks() -> None:
    transport = make_lab_mock_transport(variant="mixed")
    engine = ScanEngine(transport_factory=lambda _: transport)
    cfg = ScanConfig.from_dict({"target_origin": "http://127.0.0.1:8081", "mode": "public"})
    record = engine.run(cfg)
    assert record.status == "completed"
    assert [r.check_id for r in record.sorted_results()] == [
        "WEB-001",
        "WEB-002",
        "WEB-005",
        "WEB-008",
    ]


def test_full_mode_failed_login_preserves_public_results_and_marks_partial() -> None:
    transport = make_lab_mock_transport(variant="secure")
    engine = ScanEngine(transport_factory=lambda _: transport)
    cfg = ScanConfig.from_dict(
        {
            "target_origin": "http://127.0.0.1:8081",
            "mode": "full",
            "analyst_username": "analyst",
            "analyst_password": "BAD-PASSWORD",
            "admin_username": "admin",
            "admin_password": "admin-lab",
        }
    )
    record = engine.run(cfg)
    assert record.status == "partial"
    by_id = {r.check_id: r for r in record.results}
    for cid in ("WEB-001", "WEB-002", "WEB-005", "WEB-008"):
        assert by_id[cid].status == "pass"
    for cid in ("WEB-003", "WEB-004", "WEB-006", "WEB-007"):
        assert by_id[cid].status == "inconclusive"
    assert "BAD-PASSWORD" not in str(record.to_api_dict())


def test_request_timeout_preserves_other_checks_and_marks_partial() -> None:
    transport = make_lab_mock_transport(variant="secure", timeout_paths={"/diagnostics"})
    engine = ScanEngine(transport_factory=lambda _: transport)
    cfg = ScanConfig.from_dict({"target_origin": "http://127.0.0.1:8081", "mode": "public"})
    record = engine.run(cfg)
    assert record.status == "partial"
    by_id = {r.check_id: r for r in record.results}
    assert by_id["WEB-001"].status == "pass"
    assert by_id["WEB-002"].status == "pass"
    assert by_id["WEB-005"].status == "pass"
    assert by_id["WEB-008"].status == "error"


def test_missing_resource_404_marks_partial() -> None:
    transport = make_lab_mock_transport(variant="secure", missing_paths={"/admin"})
    engine = ScanEngine(transport_factory=lambda _: transport)
    cfg = ScanConfig.from_dict(
        {
            "target_origin": "http://127.0.0.1:8081",
            "mode": "full",
            "analyst_username": "analyst",
            "analyst_password": "analyst-lab",
            "admin_username": "admin",
            "admin_password": "admin-lab",
        }
    )
    record = engine.run(cfg)
    assert record.status == "partial"
    by_id = {r.check_id: r for r in record.results}
    assert by_id["WEB-006"].status == "error"
    assert by_id["WEB-006"].evidence == "admin=HTTP 404"
    assert by_id["WEB-007"].status == "pass"


def test_all_requests_unreachable_marks_failed() -> None:
    def fail_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    engine = ScanEngine(transport_factory=lambda _: httpx.MockTransport(fail_handler))
    cfg = ScanConfig.from_dict({"target_origin": "http://127.0.0.1:8081", "mode": "public"})
    record = engine.run(cfg)
    assert record.status == "failed"
    assert all(r.status == "error" for r in record.results)


def test_configurable_paths_fields_and_cookie_name() -> None:
    custom_paths = {
        "catalog": "/v2/shop",
        "login": "/signin",
        "whoami": "/me",
        "profile": "/account",
        "admin": "/ops",
        "diagnostics": "/err",
    }
    transport = make_lab_mock_transport(
        variant="secure",
        paths=custom_paths,
        username_field="user",
        password_field="pass",
        cookie_name="sid",
    )
    engine = ScanEngine(transport_factory=lambda _: transport)
    cfg = ScanConfig.from_dict(
        {
            "target_origin": "http://127.0.0.1:8082",
            "mode": "full",
            "catalog_path": "/v2/shop",
            "login_path": "/signin",
            "whoami_path": "/me",
            "profile_path": "/account",
            "admin_path": "/ops",
            "diagnostics_path": "/err",
            "username_field": "user",
            "password_field": "pass",
            "session_cookie_name": "sid",
            "analyst_username": "analyst",
            "analyst_password": "analyst-lab",
            "admin_username": "admin",
            "admin_password": "admin-lab",
        }
    )
    record = engine.run(cfg)
    assert record.status == "completed"
    assert all(r.status == "pass" for r in record.results)


def test_dynamic_session_token_redacted_from_all_results() -> None:
    import json

    leaked_token = "live-session-tok-777888999"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/login":
            return httpx.Response(
                200,
                headers=[("set-cookie", f"lab_session={leaked_token}; Path=/; HttpOnly; SameSite=Lax")],
                content=json.dumps({"authenticated": True}).encode(),
            )
        if request.url.path == "/whoami":
            return httpx.Response(200, content=json.dumps({"role": "analyst"}).encode())
        if request.url.path == "/catalog":
            # Target maliciously/accidentally echoes the live session token in a header!
            return httpx.Response(
                200,
                headers=[
                    ("content-type", "text/html"),
                    ("content-security-policy", f"frame-ancestors 'none'"),
                    ("x-content-type-options", f"bad-{leaked_token}"),
                ],
                content=b"<h1>Catalog</h1>",
            )
        return httpx.Response(401, content=b"{}")

    cfg = ScanConfig.from_dict(
        {
            "target_origin": "http://127.0.0.1:8081",
            "mode": "full",
            "analyst_username": "analyst",
            "analyst_password": "analyst-lab",
            "admin_username": "admin",
            "admin_password": "admin-lab",
        }
    )
    record = ScanEngine(transport_factory=lambda _: httpx.MockTransport(handler)).run(cfg)
    assert leaked_token not in json.dumps(record.to_api_dict())
