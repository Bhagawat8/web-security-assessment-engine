# SecOps Web Application Security Assessment Engine

A reusable, industry-grade Python/Flask web application security assessment engine built for the **SecOps Solution Backend Engineering Challenge**. All eight required security checks (`WEB-001` through `WEB-008`) are implemented directly in Python (no wrapped external scanners), with configurable target origins, resource paths, form-login contracts, isolated role sessions, strict outbound safety controls, and single-source-of-truth JSON, HTML, and CSV reporting.

> **Confidentiality & Scope:** Run scans **only** against the supplied local loopback lab (`lab.py`). Keep this project and any Git repository **private** — public repositories, public posts, and sending repository links as the submission are prohibited by the challenge brief. Submit only the packaged ZIP per [SUBMISSION.md](SUBMISSION.md).

**Quick Navigation:**
[What We Built](#1-what-the-challenge-asks-for) ·
[Quick Start](#2-quick-start) ·
[Architecture & Structure](#3-architecture--product-structure) ·
[Tech Stack](#4-tech-stack--why-we-chose-it) ·
[How We Solved Every Problem](#5-how-we-solved-every-problem) ·
[Why This Implementation Stands Out](#6-why-this-implementation-stands-out) ·
[JSON API & Config](#7-json-api--configuration-reference) ·
[Research & Decisions (1-Page Note)](#8-research-and-decisions-1-page-engineering-note) ·
[Testing & Verification](#9-testing--verification-summary)

---

## 1. What the Challenge Asks For

The assignment requires building a reusable web security assessment application using **Python 3.10+ and Flask** that:

- Accepts an **authorized target origin**, **configurable resource paths**, and **configurable form-login / session verification settings** (evaluators may rename paths, form fields, cookies, and response bodies).
- Supports two modes:
  - **`public`**: runs `WEB-001`, `WEB-002`, `WEB-005`, and `WEB-008` (4 checks).
  - **`full`**: runs all 8 checks (`WEB-001`–`WEB-008`) with isolated **public**, **analyst**, and **admin** sessions (using the analyst session for cookie and caching checks).
- Enforces **request timeouts** and **authorized-origin checks before every request including redirects**.
- Isolates failures so completed results are preserved and reports accurate scan status: `completed`, `partial`, or `failed`.
- Keeps **passwords and session tokens out of logs and reports**.
- Escapes untrusted **HTML** and guards **CSV** exports against spreadsheet formula injection.
- Exposes a **simple web UI**, **HTML and CSV report downloads**, and a **JSON API** (`GET /api/scans/{scan_id}`) backed by the exact same canonical result data.
- Includes **automated tests**, **example HTML & CSV reports**, a concise **engineering decision note**, and a top-level **`SUBMISSION.md`**.

MFA, SSO, and HTTPS-only checks (HSTS, `Secure` cookie flag) are explicitly outside the local-HTTP lab scope.

---

## 2. Quick Start

### Prerequisites
- Python **3.10+** (verified on **Python 3.14.4** on Windows and fresh-copy virtualenvs).

### Install Dependencies
```powershell
# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```
```bash
# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

### Start the Local Lab (Separate Terminals)
```bash
python lab.py                               # Mixed (intentional weaknesses): http://127.0.0.1:8081
python lab.py --variant secure --port 8082  # Secure baseline:               http://127.0.0.1:8082
```

### Start the Assessment Engine
```bash
python app.py                               # Web UI & JSON API:             http://127.0.0.1:5000
```

### Run Automated Tests
```bash
pytest -v                                   # Full suite: 76 unit, mock, API, live-WSGI & lab tests
pytest tests/test_parsers.py -k framing_csp_precedence -v
```

### Verify Against `lab.py`
Open `http://127.0.0.1:5000`, enter `http://127.0.0.1:8081` (or `:8082`), mode **Full**, credentials `analyst` / `analyst-lab` and `admin` / `admin-lab`, and click **Start Scan**. Download the HTML/CSV reports or open the JSON API directly from the results page. Pre-generated outputs are included in `examples/`.

*(Full copy-paste `curl` commands and packaging steps are in [SUBMISSION.md](SUBMISSION.md).)*

---

## 3. Architecture & Product Structure

The core scanner engine has **zero Flask dependency**, so checks, parsers, HTTP safety controls, and report serializers can be tested independently and reused from a CLI, worker, or API without modification.

```text
  [ Web Browser / API Client ]
               |
               v
  +----------------------------------------------------------+
  | Flask Web & API Layer (app.py, templates/, static/)      |
  |  - Strict CSP (zero 'unsafe-inline'), CSRF + Origin guard|
  |  - UI: /, POST /scans, /scans/<id>                       |
  |  - API: /health, /api/scans, /api/scans/<id>             |
  |  - Downloads: /report.html (SHA-256 CSP), /report.csv    |
  +--------------------------+-------------------------------+
                             | validated ScanConfig
                             v
  +----------------------------------------------------------+
  | ScanManager & ScanStore (scanner/store.py)               |
  |  - Bounded ThreadPoolExecutor(max_workers=2) + atexit    |
  |  - Done-callback crash guard -> never stuck at 'running' |
  |  - Lock-guarded OrderedDict store (max_scans=100)        |
  +--------------------------+-------------------------------+
                             |
                             v
  +----------------------------------------------------------+
  | ScanEngine (scanner/engine.py)                           |
  |  - Isolated SafeHttpClient per context:                  |
  |      public_client | analyst_client | admin_client       |
  |  - Dynamic secret registration (passwords + live tokens) |
  |  - Per-check try/except fault isolation                  |
  +--------------------------+-------------------------------+
                             |
            +----------------+----------------+
            v                                 v
  +-------------------------+     +--------------------------+
  | SafeHttpClient          |     | Declarative Registry     |
  | (scanner/http_client.py)|     | (scanner/checks/)        |
  | - Origin check per hop  |     | - WEB-001 .. WEB-008     |
  | - Loopback/IP guard     |     | - Strict spec parsers    |
  | - Wall-clock deadline   |     |   (scanner/parsers.py)   |
  | - 1 MiB body cap        |     +--------------------------+
  +-------------------------+
                             |
                             v
                  Canonical ScanRecord
                  /         |         \
                 v          v          v
             JSON API   HTML Report  CSV Report
           (exact order) (autoescape) (formula-safe)
```

### Directory Map

```text
.
├── app.py                        # Flask app factory, routes, CSRF/Origin guards, security headers
├── lab.py                        # Supplied local assessment lab (kept unmodified)
├── requirements.txt              # Minimal runtime deps: Flask, httpx
├── requirements-dev.txt          # Runtime deps + pytest
├── README.md                     # Full project overview, API docs & 1-page engineering note
├── SUBMISSION.md                 # Step-by-step clean-copy install, run, test & limits guide
├── scanner/
│   ├── __init__.py               # Public package exports
│   ├── models.py                 # Typed dataclasses, origin/IP/path validation, canonical JSON dicts
│   ├── redaction.py              # Password/URL-encoded/cookie/query scrubbing + thread-safe filter
│   ├── http_client.py            # Origin-pinned client, manual redirect loop, total deadline, body cap
│   ├── auth.py                   # Form login (handles HTTP 200 authenticated=false) & whoami check
│   ├── parsers.py                # Spec parsers: CSP3 frame-ancestors, XFO, nosniff, Set-Cookie, Cache-Control
│   ├── engine.py                 # Session isolation, dynamic token redaction, fault-isolated runner
│   ├── store.py                  # Thread-safe in-memory store + bounded executor + crash safety net
│   ├── reports.py                # Cached Jinja HTML renderer, SHA-256 CSP hash, formula-safe CSV
│   └── checks/
│       ├── __init__.py           # Declarative CHECK_REGISTRY (WEB-001..WEB-008) & ScanContext
│       ├── public_checks.py      # WEB-001, WEB-002, WEB-005, WEB-008
│       └── auth_checks.py        # WEB-003, WEB-004, WEB-006, WEB-007
├── templates/
│   ├── base.html                 # Shared layout & styled error cards (403/404/413)
│   ├── index.html                # Scan config form (CSRF, inline per-field errors) & recent scans table
│   ├── scan_detail.html          # Auto-polling status view, KPI cards, findings & downloads
│   └── report.html               # Standalone offline HTML report (zero scripts, hashed CSS CSP)
├── static/
│   ├── styles.css                # Responsive CSS (1280px layout, .nowrap & scroll-shadow cues)
│   └── poll.js                   # Progressive-enhancement status poller (textContent only, timeout notice)
├── examples/                     # Live-generated mixed (8081) & secure (8082) JSON/HTML/CSV outputs
└── tests/                        # 76 automated tests across 9 modules
    ├── conftest.py               # MockTransport lab simulator + live lab.py subprocess fixtures
    ├── test_parsers.py           # CSP3 precedence/wildcards, XFO, nosniff, RFC 6265bis & RFC 9111
    ├── test_redaction.py         # Cookie/password/URL-encoded/query masking & refcounted filter
    ├── test_http_client.py       # Origin/IP/redirect-loop/302-vs-307-308/trickle-deadline/bool checks
    ├── test_auth.py              # HTTP 200 authenticated=false, role mismatch, 401 & 404 coverage gap
    ├── test_checks_unit.py       # Pass/fail/inconclusive/N/A/error for every check WEB-001..WEB-008
    ├── test_engine.py            # Public/full modes, partial/failed, configurability, token redaction
    ├── test_reports.py           # XSS escaping, CSV formula/Unicode neutralization, SHA-256 CSP, parity
    ├── test_api_and_ui.py        # Routes, CSRF, Origin: null, 409, 413, concurrency, live Werkzeug test
    └── test_lab_integration.py   # End-to-end live scans against unmodified lab.py (mixed & secure)
```

---

## 4. Tech Stack & Why We Chose It

| Component | Choice | Why |
| --- | --- | --- |
| Language | Python `3.10+` (`dataclasses`, typing) | Explicitly required; clean, maintainable, standard across security tooling. |
| Web framework | **Flask 3.x** + **Jinja2** | Explicitly required; autoescaping on by default; zero Node.js/bundler overhead so evaluators run immediately in a fresh virtualenv. |
| HTTP client | **httpx** | Preserves multiple raw `Set-Cookie` headers verbatim via `headers.get_list("set-cookie")` (critical for `WEB-003`/`WEB-004`), supports `follow_redirects=False` and `httpx.Timeout`, and provides `httpx.MockTransport` for deterministic zero-socket unit tests. |
| Parsing & exports | Python stdlib (`urllib.parse`, `ipaddress`, `email.utils`, `csv`, `hashlib`, `hmac`, `threading`, `concurrent.futures`) | Minimal attack surface and minimal dependency footprint (`Flask` + `httpx` only at runtime). |
| Storage | Thread-safe in-memory `OrderedDict` (`max_scans=100`) | Explicitly permitted by the brief; keeps setup zero-config with no external DB or Docker required. |
| Testing | **pytest** + Flask `test_client` + `httpx.MockTransport` + live `werkzeug` + live `lab.py` | Fast (76 tests in ~6–7s) with real end-to-end verification and no 150 MB Playwright download barrier for reviewers. |

No existing scanner is wrapped — every check and header parser is implemented directly in this repository.

---

## 5. How We Solved Every Problem

### 5.1 Security Checks Matrix (`WEB-001`–`WEB-008`)

Check IDs are permanently fixed across JSON, HTML, CSV, and the Web UI.

| Check | Title | Mode | Auth Context | Default Path | Key Rule & Nuances | Mixed (`:8081`) | Secure (`:8082`) | Failure Severity |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `WEB-001` | Framing protection | public, full | `public` | `/catalog` | Enforced CSP `frame-ancestors` takes strict precedence over `X-Frame-Options`; ignores `Report-Only`; rejects `*`, bare schemes, `https://*.com`, `ALLOW-FROM`, conflicts, and bad ports; JSON is `not_applicable`; HTML `401`/`403` is `inconclusive`. | `pass` | `pass` | `medium` |
| `WEB-002` | MIME sniffing protection | public, full | `public` | `/catalog` | Strict `X-Content-Type-Options: nosniff` (reuses cached public `/catalog` fetch); rejects missing/conflicting values; HTML `401`/`403` is `inconclusive`. | `pass` | `pass` | `low` |
| `WEB-003` | Session cookie `HttpOnly` | full | `analyst` | `/login` | Parses raw `Set-Cookie` headers; matches configured cookie name only; ignores unrelated & deleted cookies (`Max-Age<=0` or past `Expires` with RFC 6265 `Max-Age` precedence); rejects CTLs & >4096-octet headers; redacts value. | `fail` | `pass` | `medium` |
| `WEB-004` | Session cookie `SameSite` | full | `analyst` | `/login` | Requires explicit `SameSite=Lax` or `Strict`; rejects missing (no browser-default assumption), `None`, empty, or conflicting duplicates; documents 2-min `Lax+POST` grace window & CSRF limitations; redacts value with no duplicate attribute text. | `pass` | `pass` | `medium` |
| `WEB-005` | Authentication enforcement | public, full | `public` | `/private/profile` | Unauthenticated `401`/`403` or same-origin redirect to login (`/login` or `/login/`) passes; `200` exposing configured profile indicator fails; falsy JSON (`false`/`0`/`""`) and JSON error payloads do not false-positive; ambiguous `200` is `inconclusive`. | `pass` | `pass` | `high` |
| `WEB-006` | Role enforcement | full | `admin` | `/admin` | Uses separate verified `admin` and `analyst` sessions. Verifies admin baseline receives the record first (else `inconclusive`/`error`); fails if analyst also receives the record; passes if analyst receives `401`/`403`/login redirect. | `fail` | `pass` | `high` |
| `WEB-007` | Sensitive response caching | full | `analyst` | `/private/profile` | Requires bare `Cache-Control: no-store` directive (RFC 9111 §5.2) via quote-aware comma splitter; rejects `no-store=false`, `no-store="foo"`, `must-understand, no-store` (§5.2.2.3), `private`, `no-cache`, `public`, and absent headers. | `fail` | `pass` | `medium` |
| `WEB-008` | Diagnostic disclosure | public, full | `public` | `/diagnostics` | Checks response body regardless of status code (**HTTP `500` alone passes**). Recursively inspects JSON for configured `diagnostic_field` (`debug_trace`); strict on key presence (notes `(empty/null)`). Non-JSON fallback matches structured `field:`/`field=`/`<field>` patterns so prose like *"debug_trace is disabled"* does not false-positive. | `fail` | `pass` | `medium` |

### 5.2 Outbound Safety, Redirects & Timeouts
- **Origin pinning on every hop:** `SafeHttpClient` sets `follow_redirects=False` and runs a manual redirect loop validating `(scheme, hostname, effective_port)` via `urljoin` **before every request**. Cross-origin redirects (different scheme, host, or port) are blocked before any packet is sent; circular loops and chains beyond `max_redirects` raise `RedirectLimitError`.
- **Standard POST redirect semantics:** `301`/`302`/`303` transition to `GET` without body; `307`/`308` preserve `POST` and body on the same origin.
- **IP & SSRF guard:** Non-loopback hosts are blocked by default (`ALLOW_NON_LOOPBACK=false`). Link-local/metadata (`169.254.169.254`, `::ffff:169.254.169.254`), unspecified (`0.0.0.0`), and multicast IPs are **always** blocked; RFC 1918/ULA private ranges require `ALLOW_PRIVATE_NETWORKS=true`. Protocol-relative paths (`//evil.example`), embedded URL credentials, and control chars are rejected.
- **Resource & slow-loris protection:** Per-request connect/read timeouts **plus** a total monotonic wall-clock deadline across redirect hops and `iter_bytes()` chunks prevent trickle responses from stalling workers, and response reading is capped at **1 MiB**.

### 5.3 Authentication & Fault Isolation
- **HTTP `200` failed login handling:** `lab.py` returns HTTP `200` with `{"authenticated": false}` for bad passwords; `scanner/auth.py` checks JSON `authenticated` AND independently verifies the session + expected role via `GET /whoami` (distinguishing `404` missing endpoint coverage gaps from `401` rejected logins).
- **Per-check exception isolation:** Every check runs inside its own `try/except`; a timeout, `404`, blocked redirect, or failed login never aborts remaining checks.
- **Final scan status rules:**
  - `completed`: every requested check reached `pass`, `fail`, or `not_applicable` *(security failures still yield `completed`!)*.
  - `partial`: at least one check concluded **and** at least one returned `inconclusive` or `error`.
  - `failed`: zero checks concluded (e.g., target unreachable on all requests) or fatal worker failure.
- **Worker crash safety net:** `ScanManager` registers a `weakref`-safe `atexit` shutdown hook and a `future.add_done_callback()` that transitions any unexpected worker crash to `status="failed"` with redacted error details — no scan can remain stuck at `running`.

### 5.4 Secret Redaction & Self-Protection of Our Flask App
- **Dynamic thread-safe redaction:** A singleton lock-protected, reference-counted `SecretRedactingFilter` is installed on both `secops.scanner` and `httpx` loggers. It scrubs raw **and URL-encoded** passwords, live session tokens discovered at login (`len >= 4`), `Cookie`/`Set-Cookie`/`Authorization` headers, and extended query parameters (`password`, `token`, `access_token`, `id_token`, `jwt`, `session_id`, `csrf_token`, `secret_key`, `bearer`). Passwords are never persisted in `ScanRecord` or echoed on `400` form errors.
- **CSRF & Fetch Metadata defense:** `POST /scans` validates a per-session CSRF token (`hmac.compare_digest`, `HttpOnly; SameSite=Lax` cookie); both `POST /scans` and `POST /api/scans` reject `Sec-Fetch-Site: cross-site` and mismatched/`null` `Origin`, and emit `Vary: Sec-Fetch-Site, Origin`. `POST /api/scans` also rejects non-JSON simple content types (`text/plain`, form-encoded).
- **Zero `'unsafe-inline'` CSP everywhere:**
  - UI routes: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
  - Downloaded standalone `report.html`: `default-src 'none'; style-src 'sha256-...'; frame-ancestors 'none'` (SHA-256 hash computed verbatim from the rendered `<style>` block)
  - Plus `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Cache-Control: no-store` on scan/API/report routes, styled `403`/`404`/`413` pages, and `204` on `/favicon.ico`.
- **Canonical HTML & CSV safety:** All three formats serialize from the same `ScanRecord.to_api_dict()`. HTML uses Jinja2 autoescaping (cached environment, zero `|safe`) and `poll.js` uses `textContent` only (with timeout/error banner). CSV neutralizes `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, and full-width Unicode variants (`＝`, `＋`, `－`, `＠`) — including after leading ASCII/Unicode whitespace or BOM — by prefixing `'`. *(Tradeoff note: Excel can strip `'` when users re-save CSVs; `\t` resists re-saving but mutates underlying programmatic values, so `'` preserves JSON/CSV data parity.)*

---

## 6. Why This Implementation Stands Out

1. **Real standards rigor, not naive regexes:** Handles W3C CSP3 `frame-ancestors` vs `X-Frame-Options` precedence, `Report-Only` exclusion, `https://*.com` wildcards, RFC 6265bis `Expires`/`Max-Age` precedence and CTL/size limits, and RFC 9111 `no-store` arguments + `must-understand` overrides.
2. **Hardened against real browser quirks:** Live Chromium QA uncovered that `Referrer-Policy: no-referrer` causes Chrome to emit `Origin: null` on same-origin `POST` form submissions — fixed via `Referrer-Policy: same-origin` and locked down with a real Werkzeug HTTP regression test (`test_live_werkzeug_static_single_date_header_and_same_origin_csrf_post`).
3. **Zero-compromise output & secret hygiene:** Zero `'unsafe-inline'` CSP even on offline HTML reports, dynamic live session-token scrubbing across results and logs, URL-encoded secret masking, and full-width Unicode CSV formula neutralization.
4. **Clean extensibility & minimal footprint:** Adding `WEB-009` takes one pure function plus one `CheckSpec` entry in `CHECK_REGISTRY` — UI, JSON API, HTML, and CSV automatically pick it up. Only two runtime packages (`Flask`, `httpx`), zero Node/DB setup.
5. **Verified from a fresh copy:** All 76 automated tests pass both in the workspace and inside a brand-new extracted ZIP + fresh virtualenv (`90 KB`, 41 clean files).

---

## 7. JSON API & Configuration Reference

| Endpoint | Method | Status Codes | Description |
| --- | --- | --- | --- |
| `/health` | `GET` | `200` | Returns `{"status": "ok"}`. |
| `/api/scans` | `GET` | `200` | Lists recent scan summaries (no secrets). |
| `/api/scans` | `POST` | `202`, `201`, `400`, `403`, `413` | Starts scan async (`202`, `Location` header) or synchronously with `?sync=true` (`201`). |
| `/api/scans/{scan_id}` | `GET` | `200`, `404` | Canonical scan payload (`scan_id`, `status`, `summary`, ordered `results`). |
| `/api/scans/{scan_id}/report.html` | `GET` | `200`, `404`, `409` | Download standalone autoescaped HTML report (`409` while `running`). |
| `/api/scans/{scan_id}/report.csv` | `GET` | `200`, `404`, `409` | Download formula-safe UTF-8 CSV report (`409` while `running`). |

### Example `POST /api/scans?sync=true` Body
```json
{
  "target_origin": "http://127.0.0.1:8081",
  "mode": "full",
  "timeout_seconds": 5,
  "max_redirects": 5,
  "paths": {
    "catalog_path": "/catalog",
    "login_path": "/login",
    "whoami_path": "/whoami",
    "profile_path": "/private/profile",
    "admin_path": "/admin",
    "diagnostics_path": "/diagnostics"
  },
  "auth": {
    "username_field": "username",
    "password_field": "password",
    "session_cookie_name": "lab_session",
    "login_success_key": "authenticated",
    "whoami_role_key": "role",
    "analyst_username": "analyst",
    "analyst_password": "<analyst-password>",
    "analyst_role": "analyst",
    "admin_username": "admin",
    "admin_password": "<admin-password>",
    "admin_role": "admin"
  },
  "indicators": {
    "profile_json_key": "profile",
    "profile_indicator": "Synthetic profile",
    "admin_json_key": "admin_record",
    "admin_indicator": "Synthetic restricted record",
    "diagnostic_field": "debug_trace"
  }
}
```
*(Flat top-level keys are also accepted for convenience. `paths`, `auth`, and `indicators` reject non-object JSON values with `400`.)*

### Example Result Entry (`GET /api/scans/{scan_id}`)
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
Failed checks additionally include `severity` (`critical` | `high` | `medium` | `low`) and `rationale`. `auth_context` is strictly `public`, `analyst`, or `admin`.

### Optional Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `FLASK_HOST` / `FLASK_PORT` | `127.0.0.1` / `5000` | Bind address and port for `python app.py`. |
| `FLASK_SECRET_KEY` | Random ephemeral 32 bytes | Fixed secret key for WSGI/multi-process deployments. |
| `SESSION_COOKIE_SECURE` | `false` | Set `true` behind HTTPS in production. |
| `ALLOW_NON_LOOPBACK` | `false` | Set `true` only for explicitly authorized non-loopback targets. |
| `ALLOW_PRIVATE_NETWORKS` | `false` | Set `true` only when scanning authorized RFC 1918/ULA targets (metadata/unspecified/multicast remain blocked). |
| `LOG_LEVEL` | `INFO` | Application log level. |

---

## 8. Research and Decisions (1-Page Engineering Note)

*(Scoped to fit a single printed page for quick reviewer scanning.)*

- **Decision tested (`WEB-001`):** Enforced `Content-Security-Policy` `frame-ancestors` vs. `X-Frame-Options` precedence and `Report-Only` headers.
- **Expected:** A naive check accepting *either* header would pass `CSP: frame-ancestors *` paired with `X-Frame-Options: DENY` or treat `Content-Security-Policy-Report-Only: frame-ancestors 'none'` as enforced.
- **Observed:** Per the W3C CSP3 specification cited by OWASP, if an **enforced** CSP includes `frame-ancestors`, browsers **must ignore** `X-Frame-Options`; `Report-Only` policies never block framing.
- **Decided:** [scanner/parsers.py](scanner/parsers.py) evaluates enforced CSP policies first (first-duplicate-directive-wins per policy; cross-policy intersection across multiple/comma-joined policies, combining all unique failure reasons). When enforced `frame-ancestors` exists, `X-Frame-Options` never rescues a weak directive (`*`, bare schemes, `https://*.com`, mixed `'none'`), and `Report-Only` is noted only as non-enforced. Fallback to `X-Frame-Options` (`DENY` / `SAMEORIGIN`, rejecting `ALLOW-FROM` and conflicts) applies only when no enforced `frame-ancestors` is present.
- **Rerunnable test:** `pytest tests/test_parsers.py -k framing_csp_precedence -v`
- **Sources:**
  [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) ·
  [Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html) ·
  [CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) ·
  [CSV Injection](https://community.owasp.org/attacks/CSV_Injection) ·
  [W3C CSP3](https://www.w3.org/TR/CSP3/#directive-frame-ancestors) ·
  [RFC 6265bis](https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html) ·
  [RFC 9111](https://httpwg.org/specs/rfc9111.html) ·
  [WSTG 4.11.9](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/11-Client-side_Testing/09-Testing_for_Clickjacking/) ·
  [WSTG 4.6.2](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes/) ·
  [WSTG 4.4.6](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/04-Authentication_Testing/06-Testing_for_Browser_Cache_Weaknesses/) ·
  [WSTG 4.8.1](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling/)
- **Key limitation:** Point-in-time inspection of configured paths cannot detect unscanned routes, DoubleClickjacking, client-side Cache API (`caches`), BFCache history quirks, same-origin XSS abusing `HttpOnly` cookies, or reverse-proxy `add_header` inheritance gaps. DNS-level IP pinning is omitted in the local prototype, and the in-memory `ScanStore` is single-process and non-persistent across restarts.
- **Scaling concurrent scans:** Replace bounded `ThreadPoolExecutor(max_workers=2)` + lock-guarded `OrderedDict` (`max_scans=100`) with PostgreSQL (or SQLite), a durable queue (RQ/Celery), per-target rate limits, explicit scan cancellation, DNS/IP pinning, and Waitress/Gunicorn behind TLS.
- **Adding a new check (`WEB-009`):** Write one pure function (`ScanContext -> CheckResult`) and append a `CheckSpec` entry to `CHECK_REGISTRY` in [scanner/checks/\_\_init\_\_.py](scanner/checks/__init__.py); engine, UI, JSON, HTML, and CSV pick it up automatically.

---

## 9. Testing & Verification Summary

- **Automated suite (`pytest -v`):** **76 / 76 passed** covering:
  - Failed login (`HTTP 200` `authenticated=false`), role mismatch, `whoami` `401` and `404` coverage gaps
  - Secure & insecure responses for every check `WEB-001`–`WEB-008`, including `HTTP 500` generic error pass, non-HTML `not_applicable`, HTML `401`/`403` `inconclusive`, trailing-slash redirects, falsy/error JSON non-false-positives
  - Strict CSP3 host/wildcard parsing, RFC 6265bis `Expires`/`Max-Age`/CTL/size/duplicate checks, RFC 9111 `no-store` argument & `must-understand` rejection
  - Cross-origin & different-port redirect blocking before send, `302` vs `307`/`308` POST semantics, redirect loops, timeouts, slow-loris wall-clock deadline, 1 MiB body cap
  - Metadata/unspecified/multicast/private IP guards, `bool` rejection, non-dict nested validation
  - Dynamic live session-token scrubbing, URL-encoded passwords, extended query keys, refcounted shared logger filter (`secops.scanner` + `httpx`)
  - XSS HTML escaping, SHA-256 CSP hash, CSV ASCII + `\n` + Unicode/full-width formula neutralization, JSON/HTML/CSV parity
  - CSRF token, `Origin: null` / `Sec-Fetch-Site: cross-site` rejection, `Vary` headers, `409` while running, `413` styled HTML, worker crash callback, 6-way concurrent thread safety, single `Date` header on static files (live Werkzeug), and end-to-end scans against unmodified `lab.py` (`mixed` & `secure`).
- **Live Chromium QA:** Full interactive pass verified (homepage, single `Date` header on static assets, `Vary` headers, validation auto-opening `<details>`, metadata IP block, mixed/secure/public/failed-login/404/unreachable scans, SHA-256 CSP hash byte-for-byte match on `report.html`, exact `text/csv; charset=utf-8` on `report.csv`, and `768px` responsive table layout).
- **Fresh-copy ZIP test:** Packaged 41 clean files (`90 KB`, excluding `.venv/`, `__pycache__/`, `.pytest_cache/`, `trash/`, `project_data/`), extracted to a clean directory with a fresh virtualenv, installed `requirements-dev.txt`, and ran `pytest -q` → **76 passed**.
