# SecOps Web Application Security Assessment Engine

[![CI](https://github.com/Bhagawat8/web-security-assessment-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/Bhagawat8/web-security-assessment-engine/actions/workflows/ci.yml)

Reusable Python/Flask engine implementing checks `WEB-001` through `WEB-008` directly (no wrapped external scanners), with configurable target origin, paths, form-login contract, isolated role sessions, and canonical JSON, HTML, and CSV outputs.

> **Confidentiality:** Test only against the supplied loopback lab (`lab.py`). Keep this project and any Git repo **private**; do not publish it or submit repository links. See [SUBMISSION.md](SUBMISSION.md) for clean-copy run steps.

## Quick Start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

```bash
python lab.py                               # mixed lab:  http://127.0.0.1:8081
python lab.py --variant secure --port 8082  # secure lab: http://127.0.0.1:8082
python app.py                               # UI & API:   http://127.0.0.1:5000
pytest -v                                   # 76 automated tests
```

Or run the UI & API in Docker:

```bash
docker build -t web-security-assessment-engine .
docker run --rm -p 5000:5000 -e FLASK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')" web-security-assessment-engine
```

## Architecture & Stack

- **Runtime:** Python `3.10+`, **Flask 3.x** (Jinja2 autoescaping, zero Node build step), **httpx** (preserves raw `Set-Cookie` lists, manual redirect control, `MockTransport` testing).
- **Zero Flask coupling in `scanner/`:** `app.py` handles HTTP/UI/CSRF/CSP; `scanner/` holds pure config validation, parsers, checks, redaction, and report rendering.

```text
app.py (Flask UI + JSON API + CSRF/CSP)
  -> scanner/store.py (bounded ThreadPoolExecutor + thread-safe OrderedDict + crash guard)
    -> scanner/engine.py (isolated public / analyst / admin SafeHttpClient sessions)
      -> scanner/checks/ (CHECK_REGISTRY: WEB-001..WEB-008 + shared common.py helpers)
        -> Canonical ScanRecord -> JSON API | HTML (autoescape, hashed CSP) | CSV (formula-safe)
```

Key files: `app.py`, `scanner/{models,parsers,http_client,auth,redaction,engine,store,reports}.py`, `scanner/checks/{__init__,common,public_checks,auth_checks}.py`, `templates/`, `static/`, `examples/`, `tests/`.

## Security Checks (`WEB-001`–`WEB-008`)

| ID | Check | Modes | Context | Default Path | Mixed (`:8081`) | Secure (`:8082`) | Fail Severity |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `WEB-001` | Framing protection | public, full | `public` | `/catalog` | `pass` | `pass` | `medium` |
| `WEB-002` | MIME sniffing protection | public, full | `public` | `/catalog` | `pass` | `pass` | `low` |
| `WEB-003` | Session cookie `HttpOnly` | full | `analyst` | `/login` | `fail` | `pass` | `medium` |
| `WEB-004` | Session cookie `SameSite` | full | `analyst` | `/login` | `pass` | `pass` | `medium` |
| `WEB-005` | Authentication enforcement | public, full | `public` | `/private/profile` | `pass` | `pass` | `high` |
| `WEB-006` | Role enforcement | full | `admin` | `/admin` | `fail` | `pass` | `high` |
| `WEB-007` | Sensitive response caching | full | `analyst` | `/private/profile` | `fail` | `pass` | `medium` |
| `WEB-008` | Diagnostic disclosure | public, full | `public` | `/diagnostics` | `fail` | `pass` | `medium` |

Scan statuses: **`completed`** (all checks concluded; security `fail`s still complete), **`partial`** (mix of concluded checks and `inconclusive`/`error`, e.g., failed login or `404`), **`failed`** (no check concluded).

## Key Safeguards

- **Origin, redirect & timeout enforcement:** Manual `follow_redirects=False` loop validates `(scheme, host, port)` before every request and hop, enforces a 1 MiB body cap, per-request timeouts, and a total monotonic wall-clock deadline against trickle responses. Non-loopback targets require `ALLOW_NON_LOOPBACK=true`; RFC 1918/ULA require `ALLOW_PRIVATE_NETWORKS=true`; metadata/unspecified/multicast IPs are always blocked.
- **Session & login verification:** `lab.py` returns HTTP `200` on invalid logins, so `scanner/auth.py` checks JSON `authenticated` and confirms role via `GET /whoami` (distinct `404` coverage-gap handling).
- **Secret redaction:** Shared lock-protected, ref-counted filter on `secops.scanner` and `httpx` masks raw + URL-encoded passwords, live session tokens (`len >= 4`), auth/cookie headers, and sensitive query params.
- **App self-protection:** Per-session CSRF token (`hmac.compare_digest`, `HttpOnly; SameSite=Lax`), `Sec-Fetch-Site` + `Origin` checks with `Vary: Sec-Fetch-Site, Origin`, `Referrer-Policy: same-origin`, zero `'unsafe-inline'` CSP (`'self'` on UI; `'sha256-...'` hash on downloaded `report.html`), and CSV formula neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, full-width Unicode variants, leading whitespace/BOM).

## JSON API

| Endpoint | Method | Status | Purpose |
| --- | --- | --- | --- |
| `/health` | `GET` | `200` | Returns `{"status": "ok"}`. |
| `/api/scans` | `GET` | `200` | Lists recent scan summaries (no secrets). |
| `/api/scans` | `POST` | `202` / `201` / `400` / `403` | Starts async scan (`202`, `Location`) or sync with `?sync=true` (`201`). |
| `/api/scans/{scan_id}` | `GET` | `200` / `404` | Returns `scan_id`, `status`, `summary`, ordered `results`. |
| `/api/scans/{scan_id}/report.html` | `GET` | `200` / `404` / `409` | Downloads standalone HTML report (`409` while running). |
| `/api/scans/{scan_id}/report.csv` | `GET` | `200` / `404` / `409` | Downloads formula-safe UTF-8 CSV (`409` while running). |

```json
POST /api/scans?sync=true
{
  "target_origin": "http://127.0.0.1:8081",
  "mode": "full",
  "analyst_username": "analyst",
  "analyst_password": "<password>",
  "admin_username": "admin",
  "admin_password": "<password>",
  "paths": {
    "catalog_path": "/catalog", "login_path": "/login", "whoami_path": "/whoami",
    "profile_path": "/private/profile", "admin_path": "/admin", "diagnostics_path": "/diagnostics"
  }
}
```

Result entry (`pass` example; failures add `severity` and `rationale`):

```json
{
  "check_id": "WEB-002",
  "title": "MIME sniffing protection",
  "resource": "/catalog",
  "auth_context": "public",
  "status": "pass",
  "evidence": "nosniff",
  "explanation": "Required header present. Note: effectiveness also depends on serving accurate Content-Type headers (including charset for HTML).",
  "remediation": ""
}
```

Optional env vars: `FLASK_HOST`, `FLASK_PORT`, `FLASK_SECRET_KEY`, `SESSION_COOKIE_SECURE`, `ALLOW_NON_LOOPBACK`, `ALLOW_PRIVATE_NETWORKS`, `LOG_LEVEL`.

> **Multi-worker note:** Always set a fixed `FLASK_SECRET_KEY` when running behind a multi-worker WSGI server (e.g., Gunicorn/Waitress); otherwise each worker generates random bytes and sessions/CSRF validation fail across workers.

---

## Research and Decisions (1-Page Engineering Note)

- **Decision tested (`WEB-001`):** Enforced `Content-Security-Policy` `frame-ancestors` vs. `X-Frame-Options` precedence and `Report-Only` headers.
- **Expected:** A naive check accepting *either* header would pass `CSP: frame-ancestors *` + `X-Frame-Options: DENY` or treat `Report-Only: frame-ancestors 'none'` as enforced.
- **Observed:** Per W3C CSP3 (cited by OWASP), an enforced `frame-ancestors` directive requires browsers to **ignore** `X-Frame-Options`, and `Report-Only` never enforces blocking.
- **Decided:** [scanner/parsers.py](scanner/parsers.py) evaluates enforced CSP first (first-duplicate-directive-wins per policy; cross-policy intersection across headers), rejects wildcards/bare schemes/`https://*.com`, never lets `X-Frame-Options` rescue weak enforced `frame-ancestors`, and falls back to `X-Frame-Options` (`DENY`/`SAMEORIGIN`, rejecting `ALLOW-FROM` and conflicts) only when no enforced `frame-ancestors` exists.
- **Rerunnable test:** `pytest tests/test_parsers.py -k framing_csp_precedence -v`
- **Sources:**
  [OWASP HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) ·
  [Clickjacking Defense](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html) ·
  [CSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) ·
  [CSV Injection](https://community.owasp.org/attacks/CSV_Injection) ·
  [W3C CSP3](https://www.w3.org/TR/CSP3/#directive-frame-ancestors) ·
  [RFC 6265bis](https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html) ·
  [RFC 9111](https://httpwg.org/specs/rfc9111.html) ·
  [WSTG 4.11.9](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/11-Client-side_Testing/09-Testing_for_Clickjacking/) ·
  [WSTG 4.6.2](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes/) ·
  [WSTG 4.4.6](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses/) ·
  [WSTG 4.8.1](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling/)
- **Key limitations:** Point-in-time single-path checks cannot detect unscanned routes, DoubleClickjacking, JS Cache API (`caches`), BFCache quirks, same-origin XSS abusing `HttpOnly` cookies, or proxy `add_header` gaps. DNS-level IP pinning is omitted in the local prototype, `WEB-008` strictly flags `debug_trace` key presence (including `null`, labeled `(empty/null)`), and the in-memory `ScanStore` is single-process and non-persistent. *(Excel may also strip leading `'` on CSV re-save; `'` is used over `\t` to preserve programmatic CSV/JSON parity.)*
- **Scaling concurrent scans:** Replace bounded `ThreadPoolExecutor(max_workers=2)` + `OrderedDict(max_scans=100)` with PostgreSQL (or SQLite), a durable queue (RQ/Celery), per-target rate limits, cancellation, DNS/IP pinning, and Waitress/Gunicorn behind TLS + fixed `FLASK_SECRET_KEY`.
- **Adding a check (`WEB-009`):** Write one pure function (`ScanContext -> CheckResult`) and register a `CheckSpec` in `CHECK_REGISTRY` ([scanner/checks/\_\_init\_\_.py](scanner/checks/__init__.py)) — engine, UI, JSON, HTML, and CSV pick it up automatically.

## Verification

- **76 / 76 `pytest` tests passing** covering auth/login edge cases, CSP3/RFC 6265bis/RFC 9111 parsers, redirect/timeout/IP guards, dynamic redaction, XSS/CSV neutralization, exact SHA-256 report CSP equality, concurrency, worker crash recovery, live Werkzeug HTTP protocol, and unmodified `lab.py` integration.
- **Live Chromium QA verified** across all flows, headers, `report.html` CSP, `report.csv` content type, and `768px` responsive table layout. Pre-generated outputs sit in `examples/`.
