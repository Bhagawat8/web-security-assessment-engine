"""Tests for HTML escaping, CSV formula injection protection, and format parity."""

from __future__ import annotations

import csv
import io

from scanner.models import CheckResult, ScanRecord
from scanner.reports import CSV_COLUMNS, render_csv, render_html_report, sanitize_csv_cell


def _sample_record_with_hostile_payloads() -> ScanRecord:
    rec = ScanRecord(
        scan_id="12345678-1234-1234-1234-123456789abc",
        target_origin="http://127.0.0.1:8081",
        mode="public",
        status="completed",
        completed_at="2026-12-25T10:00:00Z",
        results=[
            CheckResult(
                check_id="WEB-001",
                title="Framing protection",
                resource="/catalog",
                auth_context="public",
                status="fail",
                evidence="<script>alert('xss')</script>",
                explanation="Observed <img src=x onerror=alert(1)>",
                remediation="=cmd|' /C calc'!A0",
                severity="medium",
                rationale="+1+1",
            ),
            CheckResult(
                check_id="WEB-002",
                title="MIME sniffing protection",
                resource="/catalog",
                auth_context="public",
                status="pass",
                evidence="@SUM(1+1)",
                explanation="  =HYPERLINK('http://evil.example')",
                remediation="",
            ),
            CheckResult(
                check_id="WEB-005",
                title="Authentication enforcement",
                resource="/private/profile",
                auth_context="public",
                status="pass",
                evidence="-2+3",
                explanation="\t=1+1",
                remediation="",
            ),
        ],
    )
    return rec


def test_sanitize_csv_cell_neutralizes_formula_triggers() -> None:
    for payload in (
        "=1+1",
        "+1+1",
        "-2+3",
        "@SUM(A1)",
        "\t=1+1",
        "\r=1+1",
        "\n=1+1",
        "  =1+1",
        "\u00a0=1+1",
        "\ufeff=1+1",
        "＝1+1",
        "＋1",
        "－1",
        "＠SUM(1)",
    ):
        sanitized = sanitize_csv_cell(payload)
        assert sanitized.startswith("'"), f"Failed to sanitize {payload!r}"
    assert sanitize_csv_cell("nosniff") == "nosniff"
    assert sanitize_csv_cell("") == ""
    assert sanitize_csv_cell(None) == ""


def test_compute_style_csp_source_matches_inline_style() -> None:
    from scanner.reports import compute_style_csp_source

    html = render_html_report(_sample_record_with_hostile_payloads().to_api_dict())
    source = compute_style_csp_source(html)
    assert source.startswith("'sha256-") and source.endswith("'")


def test_html_report_escapes_untrusted_payloads() -> None:
    payload = _sample_record_with_hostile_payloads().to_api_dict()
    html = render_html_report(payload)
    assert "<script>alert('xss')</script>" not in html
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def test_csv_and_json_parity_and_formula_guard() -> None:
    payload = _sample_record_with_hostile_payloads().to_api_dict()
    csv_text = render_csv(payload)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert tuple(rows[0].keys()) == CSV_COLUMNS
    assert len(rows) == len(payload["results"])

    for row, api_item in zip(rows, payload["results"]):
        assert row["check_id"] == api_item["check_id"]
        assert row["status"] == api_item["status"]
        assert row["auth_context"] == api_item["auth_context"]

    assert rows[0]["remediation"].startswith("'=cmd|")
    assert rows[0]["rationale"] == "'+1+1"
    assert rows[1]["evidence"] == "'@SUM(1+1)"
    assert rows[1]["explanation"].startswith("'  =HYPERLINK")
    assert rows[2]["evidence"] == "'-2+3"
    assert rows[2]["explanation"].startswith("'\t=1+1")
