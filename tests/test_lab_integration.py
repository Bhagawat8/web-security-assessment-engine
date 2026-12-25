"""End-to-end integration tests against the unmodified supplied lab.py."""

from __future__ import annotations

import time

from app import create_app
from scanner.engine import ScanEngine
from scanner.models import ScanConfig


def test_live_lab_mixed_full_scan(lab_mixed_url: str) -> None:
    cfg = ScanConfig.from_dict(
        {
            "target_origin": lab_mixed_url,
            "mode": "full",
            "analyst_username": "analyst",
            "analyst_password": "analyst-lab",
            "admin_username": "admin",
            "admin_password": "admin-lab",
        }
    )
    record = ScanEngine().run(cfg)
    assert record.status == "completed"
    statuses = {r.check_id: r.status for r in record.sorted_results()}
    assert statuses == {
        "WEB-001": "pass",
        "WEB-002": "pass",
        "WEB-003": "fail",
        "WEB-004": "pass",
        "WEB-005": "pass",
        "WEB-006": "fail",
        "WEB-007": "fail",
        "WEB-008": "fail",
    }
    serialized = str(record.to_api_dict())
    assert "analyst-lab" not in serialized
    assert "admin-lab" not in serialized


def test_live_lab_secure_full_scan(lab_secure_url: str) -> None:
    cfg = ScanConfig.from_dict(
        {
            "target_origin": lab_secure_url,
            "mode": "full",
            "analyst_username": "analyst",
            "analyst_password": "analyst-lab",
            "admin_username": "admin",
            "admin_password": "admin-lab",
        }
    )
    record = ScanEngine().run(cfg)
    assert record.status == "completed"
    statuses = {r.check_id: r.status for r in record.sorted_results()}
    assert all(s == "pass" for s in statuses.values())
    assert list(statuses.keys()) == [f"WEB-00{i}" for i in range(1, 9)]


def test_live_lab_public_mode_and_missing_path_partial(lab_mixed_url: str) -> None:
    cfg = ScanConfig.from_dict(
        {
            "target_origin": lab_mixed_url,
            "mode": "public",
            "diagnostics_path": "/does-not-exist",
        }
    )
    record = ScanEngine().run(cfg)
    assert record.status == "partial"
    statuses = {r.check_id: r.status for r in record.sorted_results()}
    assert statuses == {
        "WEB-001": "pass",
        "WEB-002": "pass",
        "WEB-005": "pass",
        "WEB-008": "error",
    }


def test_live_lab_async_api_flow(lab_secure_url: str) -> None:
    app = create_app()
    client = app.test_client()
    resp = client.post(
        "/api/scans",
        json={
            "target_origin": lab_secure_url,
            "mode": "public",
        },
    )
    assert resp.status_code == 202
    scan_id = resp.get_json()["scan_id"]

    # Poll briefly for background worker completion.
    deadline = time.monotonic() + 5.0
    final = None
    while time.monotonic() < deadline:
        poll = client.get(f"/api/scans/{scan_id}").get_json()
        if poll["status"] != "running":
            final = poll
            break
        time.sleep(0.05)

    assert final is not None
    assert final["status"] == "completed"
    assert len(final["results"]) == 4
    assert client.get(f"/api/scans/{scan_id}/report.html").status_code == 200
    assert client.get(f"/api/scans/{scan_id}/report.csv").status_code == 200
