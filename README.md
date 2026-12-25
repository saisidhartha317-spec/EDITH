# EDITH — Ethical Detection & Inspection of Threats

**Security Testing, Done Responsibly.** EDITH is an academic Flask application for authorized, non-invasive website configuration inspection. Its real checks make a single bounded HTTP GET and inspect the returned status and headers. It does not crawl, exploit, brute-force, authenticate, upload data, or follow redirects.

## Features

- Responsive dashboard, scan workflow, history, findings, test cases, reports, and ethics pages.
- SQLite persistence for each completed assessment, authorization acknowledgement, and declared scope.
- Observable checks for CSP, X-Content-Type-Options, X-Frame-Options, HSTS on HTTPS, cookie attributes, and Server disclosure.
- Printable per-assessment HTML reports with browser **Print → Save as PDF**.
- Destination validation blocks localhost, private/reserved IPs, local hostnames, metadata hostname, and DNS names resolving to any non-global IP. Redirects are never followed.
- Request timeout (3s connect / 6s read), 512 KiB response read cap, descriptive user agent, an eight-submission-per-minute local throttle, escaped report content, and parameterized SQL.

All missing-header observations are Low or Informational and explicitly do not claim confirmed exploitability. TLS checks are limited to the HTTPS request's standard certificate verification; this is not a full TLS configuration audit.

## macOS installation and execution

Open Terminal and run (Python 3.10+ recommended):

```sh
cd "/Users/saisidhartha/Documents/Codex/2026-10-13/files-pasted-by-the-user-project/outputs/edith"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
export EDITH_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python app.py
```

Open <http://127.0.0.1:5000>. The server binds to loopback only. Scan history is stored in `edith.sqlite3`. Set `EDITH_DB=/path/to/file.sqlite3` to choose a different database. Use an isolated training application for localhost exercises; local targets are intentionally rejected through the user-facing scan API.

## College demonstration workflow

1. Start EDITH and walk through the Ethics & Compliance page.
2. Use a public demo endpoint only when you have permission; record the exact permitted scope in the scan form.
3. Confirm authorization and choose Quick or Standard profile.
4. Show the request status and findings; explain that header absence is an observation, not proof of exploitability.
5. Open the report and print/save it as PDF.
6. Refresh Scan History and show the persisted assessment.
7. Run unit tests separately and explain that their mock-server fixture is not a live security assessment.

## Automated tests

```sh
cd "/Users/saisidhartha/Documents/Codex/2026-10-13/files-pasted-by-the-user-project/outputs/edith"
source .venv/bin/activate
python -m unittest discover -s tests -v
```

The test suite includes invalid URL rejection, private IP rejection, authorization enforcement, header inspection against a local mock HTTP server, SQLite persistence, report output, and bounded-timeout contract. Unit tests intentionally override target validation only within the in-process test fixture to exercise loopback; the actual API continues to reject that destination. Test results are documented in `TEST_RESULTS.md`.

## API

- `POST /api/scans` JSON: `{ "target": "https://…", "scope": "…", "authorized": true, "profile": "quick" }`
- `GET /api/scans`
- `GET /api/scans/<id>`
- `GET /api/reports/<id>` (printable HTML)

The UI/API are intended for a single-user local academic demo. There is no multi-user identity or authentication layer; keep the service bound to loopback and do not expose it to a network. Authorization is recorded as an acknowledgement, not independently verified. For institutional deployment, add authenticated access control, CSRF protection, hardened DNS pinning/egress controls, and an approved destination allowlist before exposing the service.

## Troubleshooting

- **`ModuleNotFoundError`**: activate `.venv`, then run `pip install -r requirements.txt`.
- **Port already in use**: run `PORT=5050 python app.py`, then visit `http://127.0.0.1:5050`.
- **Hostname could not be resolved**: verify the URL and network; EDITH safely rejects unresolved names.
- **Destination blocked**: public scanning is supported; local/private/reserved and mixed public/private DNS answers are blocked by design.
- **Request failed or timed out**: the remote host may be unreachable or too slow; EDITH uses bounded timeouts and returns a generic safe error.
- **Chart missing offline**: Chart.js is loaded from a CDN; the rest of the app still works, but charts need network access.

## Security and ethics note

Use only against systems you own or have explicit written authorization to assess, and keep tests within the approved scope. Follow responsible disclosure, privacy obligations, institutional policies, and applicable law. Checks are non-invasive, limited, and incomplete. A clean result is not a security certification. Do not expose this demonstration server to untrusted users.
