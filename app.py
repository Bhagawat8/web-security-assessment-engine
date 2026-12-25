"""Flask web application and JSON API for the SecOps assessment engine."""

from __future__ import annotations

import hmac
import logging
import os
import secrets
from typing import Any

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from scanner.engine import ScanEngine
from scanner.models import (
    AuthSettings,
    CheckIndicators,
    ResourcePaths,
    ScanConfig,
    ValidationError,
    is_valid_scan_id,
    origin_tuple,
    parse_bool_flag,
)
from scanner.reports import compute_style_csp_source, render_csv, render_html_report
from scanner.store import ScanManager

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)


def _default_form_values() -> dict[str, Any]:
    paths = ResourcePaths()
    auth = AuthSettings()
    ind = CheckIndicators()
    return {
        "target_origin": "http://127.0.0.1:8081",
        "mode": "full",
        "timeout_seconds": "5",
        "max_redirects": "5",
        **paths.to_dict(),
        **auth.to_safe_dict(),
        "analyst_password": "",
        "admin_password": "",
        **ind.to_dict(),
    }


def _strip_passwords(values: dict[str, Any]) -> dict[str, Any]:
    sanitized = dict(values)
    sanitized["analyst_password"] = ""
    sanitized["admin_password"] = ""
    return sanitized


def create_app(
    *,
    engine: ScanEngine | None = None,
    allow_non_loopback: bool | None = None,
    allow_private_networks: bool | None = None,
) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__)
    app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_bytes(32)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = parse_bool_flag(
        os.environ.get("SESSION_COOKIE_SECURE", "false")
    )
    app.json.sort_keys = False
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024  # 256 KiB request body guard

    env_allow = parse_bool_flag(os.environ.get("ALLOW_NON_LOOPBACK", "false"))
    non_loopback_allowed = env_allow if allow_non_loopback is None else allow_non_loopback
    env_private = parse_bool_flag(os.environ.get("ALLOW_PRIVATE_NETWORKS", "false"))
    private_networks_allowed = (
        env_private if allow_private_networks is None else allow_private_networks
    )
    manager = ScanManager(engine=engine)
    app.extensions["scan_manager"] = manager
    app.extensions["allow_non_loopback"] = non_loopback_allowed
    app.extensions["allow_private_networks"] = private_networks_allowed

    @app.after_request
    def add_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        # 'same-origin' withholds referrers on cross-origin requests while preserving
        # the real Origin header on same-origin POST form submissions in Chromium.
        response.headers.setdefault("Referrer-Policy", "same-origin")
        # Downloaded standalone reports get a strict SHA-256 CSP set directly on the
        # response (zero 'unsafe-inline'); all UI/API routes get strict 'self' CSP.
        if not request.path.endswith("/report.html"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; "
                "form-action 'self'",
            )
        if request.path in ("/scans", "/api/scans") and request.method == "POST":
            response.vary.update(["Sec-Fetch-Site", "Origin"])
        if request.path.startswith("/api/") or request.path.startswith("/scans/"):
            response.headers["Cache-Control"] = "no-store"
        # send_static_file() populates Date via make_conditional(), which causes
        # Werkzeug's WSGIRequestHandler to emit a duplicate Date header.
        if request.path.startswith("/static/"):
            response.headers.pop("Date", None)
        return response

    @app.errorhandler(404)
    def handle_not_found(err: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"error": "not_found", "message": "Resource not found."}), 404
        return render_template("base.html", error_title="404 Not Found", error_message="The requested page or scan could not be found."), 404

    @app.errorhandler(413)
    def handle_too_large(err: Any) -> Any:
        if request.path.startswith("/api/"):
            return jsonify({"error": "payload_too_large", "message": "Request body too large."}), 413
        return render_template("base.html", error_title="413 Payload Too Large", error_message="The submitted request exceeded the maximum allowed size."), 413

    def _lookup_scan_or_404(scan_id: str):
        if not is_valid_scan_id(scan_id):
            abort(404)
        record = manager.get(scan_id)
        if record is None:
            abort(404)
        return record

    def _ensure_csrf_token() -> str:
        token = session.get("csrf_token")
        if not isinstance(token, str) or len(token) < 32:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    def _is_cross_site_browser_request() -> bool:
        fetch_site = request.headers.get("Sec-Fetch-Site", "").strip().lower()
        if fetch_site == "cross-site":
            return True
        origin = request.headers.get("Origin", "").strip()
        if origin:
            if origin.lower() == "null":
                return True
            try:
                return origin_tuple(origin) != origin_tuple(request.host_url)
            except ValueError:
                return True
        return False

    # ------------------------------------------------------------------
    # Web UI Routes
    # ------------------------------------------------------------------
    @app.get("/")
    def index() -> str:
        recent = [r.to_summary_dict() for r in manager.list_recent(limit=25)]
        return render_template(
            "index.html",
            form_values=_default_form_values(),
            errors={},
            recent_scans=recent,
            allow_non_loopback=non_loopback_allowed,
            csrf_token=_ensure_csrf_token(),
        )

    @app.post("/scans")
    def submit_scan_form() -> Any:
        if _is_cross_site_browser_request():
            return (
                render_template(
                    "base.html",
                    error_title="403 Forbidden",
                    error_message="Cross-site form submission rejected.",
                ),
                403,
            )
        expected_csrf = session.get("csrf_token", "")
        submitted_csrf = request.form.get("csrf_token", "")
        if (
            not isinstance(expected_csrf, str)
            or not expected_csrf
            or not hmac.compare_digest(submitted_csrf, expected_csrf)
        ):
            return (
                render_template(
                    "base.html",
                    error_title="403 Forbidden",
                    error_message=(
                        "Missing or invalid CSRF token. Ensure cookies are enabled for "
                        "this site, reload the page, and try again."
                    ),
                ),
                403,
            )

        submitted = {k: v for k, v in request.form.items() if k != "csrf_token"}
        merged = {**_default_form_values(), **submitted}
        try:
            config = ScanConfig.from_dict(
                merged,
                allow_non_loopback=non_loopback_allowed,
                allow_private_networks=private_networks_allowed,
            )
        except ValidationError as exc:
            recent = [r.to_summary_dict() for r in manager.list_recent(limit=25)]
            return (
                render_template(
                    "index.html",
                    form_values=_strip_passwords(merged),
                    errors=exc.field_errors,
                    recent_scans=recent,
                    allow_non_loopback=non_loopback_allowed,
                    csrf_token=_ensure_csrf_token(),
                ),
                400,
            )

        record = manager.start_async(config)
        return redirect(url_for("scan_detail", scan_id=record.scan_id), code=303)

    @app.get("/scans/<scan_id>")
    def scan_detail(scan_id: str) -> str:
        record = _lookup_scan_or_404(scan_id)
        return render_template("scan_detail.html", scan=record.to_api_dict())

    # ------------------------------------------------------------------
    # JSON API & Export Routes
    # ------------------------------------------------------------------
    @app.get("/favicon.ico")
    def favicon() -> Response:
        return Response(status=204)

    @app.get("/health")
    def health() -> Response:
        return jsonify({"status": "ok"})

    @app.get("/api/scans")
    def api_list_scans() -> Response:
        scans = [r.to_summary_dict() for r in manager.list_recent(limit=50)]
        return jsonify({"scans": scans})

    @app.post("/api/scans")
    def api_create_scan() -> Any:
        if _is_cross_site_browser_request():
            return (
                jsonify(
                    {
                        "error": "forbidden_origin",
                        "message": "Cross-site browser requests are not allowed.",
                    }
                ),
                403,
            )
        payload = request.get_json(silent=True)
        if payload is None:
            return (
                jsonify(
                    {
                        "error": "invalid_json",
                        "message": "Request body must be valid JSON.",
                    }
                ),
                400,
            )
        try:
            config = ScanConfig.from_dict(
                payload,
                allow_non_loopback=non_loopback_allowed,
                allow_private_networks=private_networks_allowed,
            )
        except ValidationError as exc:
            return (
                jsonify(
                    {
                        "error": "validation_error",
                        "fields": exc.field_errors,
                    }
                ),
                400,
            )

        sync_requested = parse_bool_flag(request.args.get("sync"), default=False)
        if sync_requested:
            record = manager.run_sync(config)
            resp = jsonify(record.to_api_dict())
            resp.status_code = 201
            resp.headers["Location"] = url_for("api_get_scan", scan_id=record.scan_id)
            return resp

        record = manager.start_async(config)
        resp = jsonify(record.to_api_dict())
        resp.status_code = 202
        resp.headers["Location"] = url_for("api_get_scan", scan_id=record.scan_id)
        return resp

    @app.get("/api/scans/<scan_id>")
    def api_get_scan(scan_id: str) -> Response:
        record = _lookup_scan_or_404(scan_id)
        return jsonify(record.to_api_dict())

    @app.get("/api/scans/<scan_id>/report.html")
    def api_download_html(scan_id: str) -> Any:
        record = _lookup_scan_or_404(scan_id)
        if record.status == "running":
            return (
                jsonify(
                    {
                        "error": "scan_running",
                        "message": "Scan is still running; retry once finished.",
                    }
                ),
                409,
            )
        html_body = render_html_report(record.to_api_dict())
        style_src = compute_style_csp_source(html_body)
        return Response(
            html_body,
            status=200,
            mimetype="text/html",
            headers={
                "Content-Disposition": f'attachment; filename="scan-{record.scan_id}.html"',
                "Content-Security-Policy": (
                    f"default-src 'none'; style-src {style_src}; frame-ancestors 'none'"
                ),
            },
        )

    @app.get("/api/scans/<scan_id>/report.csv")
    def api_download_csv(scan_id: str) -> Any:
        record = _lookup_scan_or_404(scan_id)
        if record.status == "running":
            return (
                jsonify(
                    {
                        "error": "scan_running",
                        "message": "Scan is still running; retry once finished.",
                    }
                ),
                409,
            )
        csv_body = render_csv(record.to_api_dict())
        return Response(
            csv_body,
            status=200,
            mimetype="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="scan-{record.scan_id}.csv"',
            },
        )

    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
