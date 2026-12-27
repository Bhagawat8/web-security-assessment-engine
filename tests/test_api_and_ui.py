"""Tests for Flask Web UI, JSON API contract, headers, validation, and downloads."""

from __future__ import annotations

import csv
import io
import re
import threading
import time

from app import create_app
from scanner.engine import ScanEngine
from tests.conftest import make_lab_mock_transport


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match, "Missing CSRF token input on index page"
    return match.group(1)


def _build_client(variant: str = "mixed"):
    transport = make_lab_mock_transport(variant=variant)
    engine = ScanEngine(transport_factory=lambda _: transport)
    app = create_app(engine=engine, allow_non_loopback=False)
    app.config["TESTING"] = True
    return app.test_client()


def test_health_and_security_headers() -> None:
    client = _build_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["Referrer-Policy"] == "same-origin"
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]


def test_index_page_and_form_validation_error() -> None:
    client = _build_client()
    index_resp = client.get("/")
    assert index_resp.status_code == 200
    csrf_token = _extract_csrf(index_resp.get_data(as_text=True))

    # Missing CSRF token must be rejected with 403.
    no_csrf = client.post("/scans", data={"target_origin": "http://127.0.0.1:8081", "mode": "public"})
    assert no_csrf.status_code == 403

    bad_resp = client.post(
        "/scans",
        data={
            "csrf_token": csrf_token,
            "target_origin": "https://example.com",
            "mode": "public",
            "analyst_password": "should-never-echo-back",
        },
    )
    assert bad_resp.status_code == 400
    body = bad_resp.get_data(as_text=True)
    assert "loopback" in body.lower()
    assert "should-never-echo-back" not in body

    # Valid form submission returns 303 redirect to /scans/<scan_id>.
    ok_resp = client.post(
        "/scans",
        data={
            "csrf_token": csrf_token,
            "target_origin": "http://127.0.0.1:8081",
            "mode": "public",
        },
    )
    assert ok_resp.status_code == 303
    assert ok_resp.headers["Location"].startswith("/scans/")
    vary = ok_resp.headers.get("Vary", "")
    assert "Sec-Fetch-Site" in vary and "Origin" in vary


def test_api_sync_scan_contract_and_downloads() -> None:
    client = _build_client("mixed")
    create_resp = client.post(
        "/api/scans?sync=true",
        json={
            "target_origin": "http://127.0.0.1:8081",
            "mode": "full",
            "analyst_username": "analyst",
            "analyst_password": "analyst-lab",
            "admin_username": "admin",
            "admin_password": "admin-lab",
        },
    )
    assert create_resp.status_code == 201
    data = create_resp.get_json()
    scan_id = data["scan_id"]
    assert create_resp.headers["Location"].endswith(f"/api/scans/{scan_id}")
    assert data["status"] == "completed"
    assert len(data["results"]) == 8

    # Verify required JSON contract keys on every result.
    required_keys = {
        "check_id",
        "title",
        "resource",
        "auth_context",
        "status",
        "evidence",
        "explanation",
        "remediation",
    }
    for item in data["results"]:
        assert required_keys.issubset(item.keys())
        assert item["auth_context"] in {"public", "analyst", "admin"}
        if item["status"] == "fail":
            assert item["severity"] in {"critical", "high", "medium", "low"}
            assert item["rationale"]

    # Secrets must never appear in API JSON.
    raw_json = create_resp.get_data(as_text=True)
    assert "analyst-lab" not in raw_json
    assert "admin-lab" not in raw_json
    assert "tok-analyst-secret-value-999" not in raw_json

    # Fetch via GET /api/scans/<id>
    get_resp = client.get(f"/api/scans/{scan_id}")
    assert get_resp.status_code == 200
    assert get_resp.headers["Cache-Control"] == "no-store"
    assert get_resp.get_json() == data

    # UI detail page
    ui_resp = client.get(f"/scans/{scan_id}")
    assert ui_resp.status_code == 200
    assert scan_id in ui_resp.get_data(as_text=True)

    # HTML download (independently recompute SHA-256 of rendered <style> block)
    import base64
    import hashlib

    html_resp = client.get(f"/api/scans/{scan_id}/report.html")
    assert html_resp.status_code == 200
    assert "attachment" in html_resp.headers["Content-Disposition"]
    html_text = html_resp.get_data(as_text=True)
    style_match = re.search(r"<style>(.*?)</style>", html_text, re.DOTALL | re.IGNORECASE)
    assert style_match is not None
    expected_hash = base64.b64encode(
        hashlib.sha256(style_match.group(1).encode("utf-8")).digest()
    ).decode("ascii")
    report_csp = html_resp.headers["Content-Security-Policy"]
    assert report_csp == (
        f"default-src 'none'; style-src 'sha256-{expected_hash}'; frame-ancestors 'none'"
    )
    assert "unsafe-inline" not in report_csp
    assert "WEB-003" in html_text
    assert "analyst-lab" not in html_text
    assert "tok-analyst-secret-value-999" not in html_text

    # CSV download matches JSON results count & IDs
    csv_resp = client.get(f"/api/scans/{scan_id}/report.csv")
    assert csv_resp.status_code == 200
    assert csv_resp.headers["Content-Type"] == "text/csv; charset=utf-8"
    assert "attachment" in csv_resp.headers["Content-Disposition"]
    csv_rows = list(csv.DictReader(io.StringIO(csv_resp.get_data(as_text=True))))
    assert [r["check_id"] for r in csv_rows] == [i["check_id"] for i in data["results"]]

    # Favicon returns 204 instead of 404 console error
    assert client.get("/favicon.ico").status_code == 204


def test_api_error_handling_for_invalid_json_and_unknown_scan() -> None:
    client = _build_client()
    assert client.post("/api/scans", data="not-json", content_type="application/json").status_code == 400
    assert client.get("/api/scans/does-not-exist").status_code == 404
    assert client.get("/api/scans/../../etc/passwd").status_code == 404
    assert client.get("/api/scans/00000000-0000-0000-0000-000000000000").status_code == 404


def test_cross_site_browser_requests_rejected() -> None:
    client = _build_client()
    r1 = client.post(
        "/api/scans",
        json={"target_origin": "http://127.0.0.1:8081", "mode": "public"},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert r1.status_code == 403

    r2 = client.post(
        "/api/scans",
        json={"target_origin": "http://127.0.0.1:8081", "mode": "public"},
        headers={"Origin": "https://evil.example"},
    )
    assert r2.status_code == 403

    r3 = client.post(
        "/api/scans",
        json={"target_origin": "http://127.0.0.1:8081", "mode": "public"},
        headers={"Origin": "null"},
    )
    assert r3.status_code == 403

    idx = client.get("/")
    csrf = _extract_csrf(idx.get_data(as_text=True))
    r4 = client.post(
        "/scans",
        data={"csrf_token": csrf, "target_origin": "http://127.0.0.1:8081", "mode": "public"},
        headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"},
    )
    assert r4.status_code == 403


def test_report_downloads_return_409_while_scan_running() -> None:
    import httpx

    release = threading.Event()
    started = threading.Event()

    def slow_handler(request: httpx.Request) -> httpx.Response:
        started.set()
        release.wait(timeout=3.0)
        return httpx.Response(
            200,
            headers=[
                ("content-type", "text/html"),
                ("content-security-policy", "frame-ancestors 'none'"),
                ("x-content-type-options", "nosniff"),
            ],
            content=b"<h1>ok</h1>",
        )

    engine = ScanEngine(transport_factory=lambda _: httpx.MockTransport(slow_handler))
    app = create_app(engine=engine, allow_non_loopback=False)
    app.config["TESTING"] = True
    client = app.test_client()

    try:
        create_resp = client.post(
            "/api/scans",
            json={"target_origin": "http://127.0.0.1:8081", "mode": "public"},
        )
        assert create_resp.status_code == 202
        scan_id = create_resp.get_json()["scan_id"]
        assert create_resp.headers["Location"].endswith(f"/api/scans/{scan_id}")
        assert started.wait(timeout=2.0)

        assert client.get(f"/api/scans/{scan_id}/report.html").status_code == 409
        assert client.get(f"/api/scans/{scan_id}/report.csv").status_code == 409
    finally:
        release.set()

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if client.get(f"/api/scans/{scan_id}").get_json()["status"] != "running":
            break
        time.sleep(0.02)
    assert client.get(f"/api/scans/{scan_id}/report.html").status_code == 200
    assert client.get(f"/api/scans/{scan_id}/report.csv").status_code == 200


def test_concurrent_scans_are_thread_safe_and_isolated() -> None:
    transport = make_lab_mock_transport(variant="secure")
    engine = ScanEngine(transport_factory=lambda _: transport)
    app = create_app(engine=engine, allow_non_loopback=False)
    app.config["TESTING"] = True

    scan_ids: list[str] = []
    lock = threading.Lock()
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            c = app.test_client()
            resp = c.post(
                "/api/scans",
                json={
                    "target_origin": "http://127.0.0.1:8081",
                    "mode": "full" if idx % 2 == 0 else "public",
                    "analyst_username": "analyst",
                    "analyst_password": f"analyst-lab" if idx % 2 == 0 else "",
                    "admin_username": "admin",
                    "admin_password": f"admin-lab" if idx % 2 == 0 else "",
                },
            )
            assert resp.status_code == 202
            with lock:
                scan_ids.append(resp.get_json()["scan_id"])
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)

    assert not errors
    assert len(scan_ids) == 6
    reader = app.test_client()
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        statuses = [reader.get(f"/api/scans/{sid}").get_json()["status"] for sid in scan_ids]
        if all(s != "running" for s in statuses):
            assert all(s == "completed" for s in statuses)
            return
        time.sleep(0.05)
    raise AssertionError("Concurrent scans did not finish in time")


def test_live_werkzeug_static_single_date_header_and_same_origin_csrf_post() -> None:
    """Browser-protocol regression test without requiring a heavy Playwright download.

    Verifies against a real Werkzeug HTTP server that:
    - static files emit only a single Date header (no duplicate Date from send_static_file)
    - GET / emits Referrer-Policy: same-origin and sets an HttpOnly+SameSite=Lax session cookie
    - same-origin POST /scans with real Origin + Sec-Fetch-Site + CSRF token returns 303
    - cross-site Origin: null POST /scans is rejected with 403
    """
    import socket
    import httpx
    from werkzeug.serving import make_server

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])

    transport = make_lab_mock_transport(variant="secure")
    app = create_app(engine=ScanEngine(transport_factory=lambda _: transport), allow_non_loopback=False)
    server = make_server("127.0.0.1", port, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with httpx.Client(follow_redirects=False) as client:
            for static_path in ("/static/styles.css", "/static/poll.js"):
                s_resp = client.get(f"{base}{static_path}")
                assert s_resp.status_code == 200
                assert len(s_resp.headers.get_list("date")) == 1

            idx = client.get(f"{base}/")
            assert idx.status_code == 200
            assert idx.headers["referrer-policy"] == "same-origin"
            set_cookie = idx.headers.get("set-cookie", "")
            assert "HttpOnly" in set_cookie and "SameSite=Lax" in set_cookie
            csrf = _extract_csrf(idx.text)

            ok = client.post(
                f"{base}/scans",
                data={"csrf_token": csrf, "target_origin": "http://127.0.0.1:8081", "mode": "public"},
                headers={"Origin": base, "Sec-Fetch-Site": "same-origin"},
            )
            assert ok.status_code == 303
            assert ok.headers["location"].startswith("/scans/")

            blocked = client.post(
                f"{base}/scans",
                data={"csrf_token": csrf, "target_origin": "http://127.0.0.1:8081", "mode": "public"},
                headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"},
            )
            assert blocked.status_code == 403
    finally:
        server.shutdown()
        thread.join(timeout=3.0)


def test_html_413_and_worker_crash_safety_net() -> None:
    from scanner.models import ScanConfig
    from scanner.store import ScanManager

    class CrashingEngine:
        def run(self, config, scan_id=None):
            raise RuntimeError("boom-secret-pw")

    mgr = ScanManager(engine=CrashingEngine())  # type: ignore[arg-type]
    cfg = ScanConfig.from_dict(
        {
            "target_origin": "http://127.0.0.1:8081",
            "mode": "public",
            "analyst_password": "boom-secret-pw",
        }
    )
    placeholder = mgr.start_async(cfg)
    deadline = time.monotonic() + 3.0
    final = None
    while time.monotonic() < deadline:
        rec = mgr.get(placeholder.scan_id)
        if rec and rec.status != "running":
            final = rec
            break
        time.sleep(0.02)
    assert final is not None
    assert final.status == "failed"
    assert "boom-secret-pw" not in str(final.to_api_dict())
    mgr.shutdown(wait=True)

    app = create_app(engine=ScanEngine(transport_factory=lambda _: make_lab_mock_transport(variant="secure")))
    app.config["MAX_CONTENT_LENGTH"] = 32
    c = app.test_client()
    r413 = c.post("/scans", data={"target_origin": "x" * 100})
    assert r413.status_code == 413
    assert "413 Payload Too Large" in r413.get_data(as_text=True)
