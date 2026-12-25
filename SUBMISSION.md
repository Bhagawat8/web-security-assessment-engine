# Submission Guide — SecOps Backend Engineering Challenge

## Tested Environment

- **Python version tested:** `Python 3.14.4` (Windows) — code is compatible with **Python 3.10+**.
- **Runtime dependencies:** `Flask>=3.0,<4.0`, `httpx>=0.27,<1.0`
- **Test dependency:** `pytest>=8.0,<10.0`

## 1. Install Dependencies

From the extracted top-level directory:

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

## 2. Start the Local Lab (Separate Terminals)

Leave `lab.py` running in its own terminal(s):

```bash
# Mixed configuration (intentional weaknesses) on http://127.0.0.1:8081
python lab.py

# Secure comparison configuration on http://127.0.0.1:8082
python lab.py --variant secure --port 8082
```

*(On macOS/Linux, substitute `python3` if `python` points elsewhere.)*

## 3. Run Automated Tests

Includes unit tests, `httpx.MockTransport` edge-case tests, Flask API/UI tests, XSS/CSV-injection tests, and live integration tests against the unmodified `lab.py`:

```bash
pytest -v
```

To rerun the specific engineering-decision test referenced in `README.md`:

```bash
pytest tests/test_parsers.py -k framing_csp_precedence -v
```

## 4. Start the Assessment Engine

In another terminal (with the virtualenv activated):

```bash
python app.py
```

Open `http://127.0.0.1:5000` in a browser.

## 5. Assess the Lab & Retrieve JSON / HTML / CSV Reports

### Option A — Web UI
1. Go to `http://127.0.0.1:5000`.
2. Target origin: `http://127.0.0.1:8081` (or `http://127.0.0.1:8082` for the secure variant).
3. Scan mode: **Full** (or **Public only** for `WEB-001`, `002`, `005`, `008`).
4. Enter lab credentials (`analyst` / `analyst-lab` and `admin` / `admin-lab`).
5. Click **Start Scan**. The results page auto-refreshes when complete and offers **Download HTML**, **Download CSV**, and **View JSON API**.

### Option B — JSON API (curl / PowerShell)

Start a synchronous scan against the mixed lab (`8081`) and save JSON, HTML, and CSV:

```bash
curl -sS -X POST "http://127.0.0.1:5000/api/scans?sync=true" \
  -H "Content-Type: application/json" \
  -d '{
    "target_origin": "http://127.0.0.1:8081",
    "mode": "full",
    "analyst_username": "analyst",
    "analyst_password": "analyst-lab",
    "admin_username": "admin",
    "admin_password": "admin-lab"
  }' > mixed_scan.json
```

Extract `scan_id` from `mixed_scan.json`, then retrieve results and reports:

```bash
SCAN_ID="<paste-scan-id>"
curl -sS "http://127.0.0.1:5000/api/scans/${SCAN_ID}"
curl -sS -o report.html "http://127.0.0.1:5000/api/scans/${SCAN_ID}/report.html"
curl -sS -o report.csv  "http://127.0.0.1:5000/api/scans/${SCAN_ID}/report.csv"
```

Pre-generated example outputs from both `mixed` (`8081`) and `secure` (`8082`) lab runs are included in `examples/`.

## Expected Results Summary

| Check | Title | Mixed (`8081`) | Secure (`8082`) |
| --- | --- | --- | --- |
| `WEB-001` | Framing protection | `pass` | `pass` |
| `WEB-002` | MIME sniffing protection | `pass` | `pass` |
| `WEB-003` | Session cookie HttpOnly | `fail` (medium) | `pass` |
| `WEB-004` | Session cookie SameSite | `pass` | `pass` |
| `WEB-005` | Authentication enforcement | `pass` | `pass` |
| `WEB-006` | Role enforcement | `fail` (high) | `pass` |
| `WEB-007` | Sensitive response caching | `fail` (medium) | `pass` |
| `WEB-008` | Diagnostic disclosure | `fail` (medium) | `pass` |
| **Scan status** | | **`completed`** | **`completed`** |

## Known Limitations

- **In-memory storage:** Scan history is held in a bounded in-memory `OrderedDict` (`max_scans=100`) and clears on restart. It is not shared across multiple server processes.
- **Single-process concurrency:** Background scans run on a bounded `ThreadPoolExecutor(max_workers=2)`. `python app.py` uses Flask's built-in development server for local evaluation (use Waitress/Gunicorn + fixed `FLASK_SECRET_KEY` for production).
- **Point-in-time header/body checks:** Does not crawl unscanned endpoints, execute JavaScript, or detect browser-side Cache API (`caches`), DoubleClickjacking, or reverse-proxy `add_header` issues on alternate routes.
- **Local HTTP scope:** Per the brief, local lab testing uses HTTP, so HTTPS-only checks (HSTS, `Secure` cookie attribute) are out of scope.
- **Loopback restriction by default:** Targets outside `127.0.0.1`, `localhost`, and `::1` are rejected unless `ALLOW_NON_LOOPBACK=true` is explicitly configured (link-local/metadata, unspecified, and multicast IPs remain blocked; RFC 1918/ULA private IPs also require `ALLOW_PRIVATE_NETWORKS=true`). DNS-level IP pinning is not performed in the local prototype.
- **Zero `'unsafe-inline'` CSP:** UI uses `script-src 'self'; style-src 'self'`; downloadable HTML reports use a computed `style-src 'sha256-...'` hash.
- **Environment variables (optional):** `FLASK_SECRET_KEY`, `SESSION_COOKIE_SECURE=true`, `ALLOW_NON_LOOPBACK=true`, `ALLOW_PRIVATE_NETWORKS=true`, `FLASK_HOST`, `FLASK_PORT`, `LOG_LEVEL`.

## Included Files & Exclusions

- Included: `app.py`, `scanner/`, `templates/`, `static/`, `tests/`, `examples/`, `requirements.txt`, `requirements-dev.txt`, `README.md`, `SUBMISSION.md`, `lab.py`.
- Excluded from submission ZIP: `.venv/`, `__pycache__/`, `.pytest_cache/`, `trash/`, `project_data/`, temporary files, and any real credentials or secrets.
