"""Canonical report serializers for JSON, HTML, and formula-safe CSV outputs."""

from __future__ import annotations

import base64
import csv
from functools import lru_cache
import hashlib
import io
from pathlib import Path
import re
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

CSV_COLUMNS: tuple[str, ...] = (
    "scan_id",
    "scan_status",
    "target_origin",
    "mode",
    "check_id",
    "title",
    "resource",
    "auth_context",
    "status",
    "severity",
    "evidence",
    "explanation",
    "rationale",
    "remediation",
)

# Includes ASCII triggers, control whitespace (\t, \r, \n), and full-width Unicode
# equivalents evaluated by some localized spreadsheet clients (OWASP CSV Injection).
_FORMULA_PREFIXES: tuple[str, ...] = (
    "=",
    "+",
    "-",
    "@",
    "\t",
    "\r",
    "\n",
    "＝",
    "＋",
    "－",
    "＠",
)
_EXTRA_LEADING_WS = " \t\r\n\v\f\u00a0\ufeff\u200b"
_STYLE_BLOCK_RE = re.compile(r"<style>(.*?)</style>", re.DOTALL | re.IGNORECASE)
_DEFAULT_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"


@lru_cache(maxsize=4)
def _get_jinja_env(resolved_dir: str) -> Environment:
    return Environment(
        loader=FileSystemLoader(resolved_dir),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection in CSV cell values.

    Any cell beginning with =, +, -, @, tab, CR, LF, or full-width equivalents
    (including after leading Unicode/ASCII whitespace or BOM) is prefixed with a
    single quote so spreadsheet apps treat it as literal text.
    """
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    stripped = text.lstrip(_EXTRA_LEADING_WS).lstrip()
    if text[0] in _FORMULA_PREFIXES or (stripped and stripped[0] in _FORMULA_PREFIXES):
        return f"'{text}"
    return text


def render_csv(scan_payload: dict[str, Any]) -> str:
    """Render canonical scan payload into formula-safe UTF-8 CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)

    scan_id = scan_payload.get("scan_id", "")
    scan_status = scan_payload.get("status", "")
    target_origin = scan_payload.get("target_origin", "")
    mode = scan_payload.get("mode", "")

    for item in scan_payload.get("results", []):
        row = [
            sanitize_csv_cell(scan_id),
            sanitize_csv_cell(scan_status),
            sanitize_csv_cell(target_origin),
            sanitize_csv_cell(mode),
            sanitize_csv_cell(item.get("check_id", "")),
            sanitize_csv_cell(item.get("title", "")),
            sanitize_csv_cell(item.get("resource", "")),
            sanitize_csv_cell(item.get("auth_context", "")),
            sanitize_csv_cell(item.get("status", "")),
            sanitize_csv_cell(item.get("severity", "")),
            sanitize_csv_cell(item.get("evidence", "")),
            sanitize_csv_cell(item.get("explanation", "")),
            sanitize_csv_cell(item.get("rationale", "")),
            sanitize_csv_cell(item.get("remediation", "")),
        ]
        writer.writerow(row)

    return buffer.getvalue()


def render_html_report(
    scan_payload: dict[str, Any],
    *,
    templates_dir: Path | None = None,
) -> str:
    """Render standalone HTML report with strict Jinja2 autoescaping (cached env)."""
    resolved = str((templates_dir or _DEFAULT_TEMPLATES_DIR).resolve())
    template = _get_jinja_env(resolved).get_template("report.html")
    return template.render(scan=scan_payload)


def compute_style_csp_source(html_body: str) -> str:
    """Return a CSP 'sha256-...' source matching the inline <style> block verbatim."""
    match = _STYLE_BLOCK_RE.search(html_body)
    if not match:
        return "'none'"
    digest = hashlib.sha256(match.group(1).encode("utf-8")).digest()
    encoded = base64.b64encode(digest).decode("ascii")
    return f"'sha256-{encoded}'"
