# ANNA AI — Build Report

**Project:** ANNA AI Cybersecurity Platform v1.0.0 (MIT)
**Tagline:** Intelligent Security. Open Knowledge. Safer Digital World.
**Built:** 2026-12-10 · **Location:** `~/workspace/anna-ai/` (48 files, excluding the local `.venv`)
**GitHub:** Not created/pushed — handled separately by the parent agent.

---

## How to run it

```bash
cd ~/workspace/anna-ai
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
cd backend
../.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
# Open http://localhost:8000  (API docs at http://localhost:8000/docs)
```

Docker: `cp .env.example .env && docker compose up --build` (see INSTALLATION.md).
Run tests: `cd backend && ../.venv/bin/python -m pytest tests/ -q`

A ready-made virtual environment with all dependencies already installed is
present in `~/workspace/anna-ai/.venv` (it is git-ignored and should not be committed).

---

## Files created per phase (spec section 30)

### Phase 1 — Repository structure & responsive dashboard
- `frontend/index.html` — SPA shell with all 16 sections, collapsible sidebar, top bar, mobile bottom nav
- `frontend/css/styles.css` — design system: deep navy + orange + green, light/dark themes, responsive, no mobile overflow
- `frontend/js/app.js` — all UI logic (every button wired to a real API action), Lucide-style inline SVG icons
- `frontend/js/i18n.js` — English/Hindi strings for the main UI, live language toggle

### Phase 2 — Backend API & database
- `backend/app/main.py` — FastAPI app: all REST endpoints, per-IP rate limiting, structured JSON errors (no stack traces), `/health`, audit logging, serves the frontend
- `backend/app/config.py` — environment-based configuration, no hardcoded secrets
- `backend/app/db.py` — SQLite schema: users, assets, authorization_records, scans, findings, reports, monitoring_jobs, monitoring_results, audit_logs, settings
- `backend/requirements.txt` — fastapi, uvicorn, httpx, dnspython, reportlab, pydantic, python-multipart, pytest

### Phase 3 — URL validation & safe scanner
- `backend/app/security.py` — URL/hostname validation, public-IP-only enforcement, DNS-rebinding guard, redirect-target re-validation, cloud-metadata/localhost/private blocking
- `backend/app/scanner.py` — real non-destructive website assessment (fetch, headers, TLS, DNS in detailed profile) across Quick/Standard/Detailed profiles

### Phase 4 — SSL/TLS & security headers
- `backend/app/checks.py` — real certificate inspection via Python `ssl`/`socket` (issuer, subject, SANs, hostname match, expiry, TLS version), header analysis for all 7 spec headers with risk/why/fix/reference per header

### Phase 5 — DNS analyzer
- In `checks.py`: A, AAAA, MX, NS, TXT, CNAME, CAA + SPF/DMARC derivation, TTLs, resolver errors surfaced honestly

### Phase 6 — Findings & risk scoring
- In `scanner.py`: full finding records (ID, title, description, asset, severity, confidence, evidence, method, timestamp, impact, fix, references, verification status); weighted risk model (Critical 40 / High 25 / Medium 12 / Low 5 / Info 1). No CVEs or evidence are ever invented; missing headers are classified as hardening gaps, never auto-"exploitable"

### Phase 7 — Reports
- `backend/app/reports.py` — real PDF (reportlab, ANNA AI branded), JSON and CSV generated from stored scan data, incl. authorization scope and limitations sections

### Phase 8 — AI Security Assistant
- `backend/app/assistant.py` — offline rule-based explainer (EN + HI knowledge base: headers, TLS, DNS, SPF, DMARC, severity, XSS, clickjacking, SSRF…) that works with no API key; optional OpenAI-compatible provider via `ANNA_AI_AI_*` env vars, clearly labeled AI-generated, and returns a clear error (never a fake answer) if the provider fails

### Phase 9 — Nmap / OWASP ZAP integrations
- `backend/app/integrations.py` — guarded connectors: authorization confirmation required, validated targets, nmap safe profile (`-sV --top-ports 20`, timeouts, sanitized output, audit log), honest "not installed" state; ZAP passive-by-default connector that honestly reports when no daemon is configured instead of inventing findings

### Phase 10 — Authorized Testing Lab
- `backend/app/lab.py` — 4 simulated/educational exercises (headers, DNS, report reading, SSL concepts), every payload labeled `simulated: true` with a SIMULATED notice; lab data is never written to the scans/findings tables
- Also in `integrations.py`: Wireshark pcap/pcapng metadata analyzer (stdlib parser: protocol distribution, packet counts, timestamps, DNS query names, HTTP request lines — no credential/content extraction, 25 MiB cap, file-type validation) and a Metasploit lab-concepts connector that never launches exploits/payloads/persistence

### Phase 11 — Monitoring
- `backend/app/monitoring.py` — authorized-asset jobs (availability, certificate, headers, DNS) with pause/resume and stored timestamped run history. Checks run on demand via "Run check now"; the UI and docs explicitly state monitoring is **not** continuous

### Phase 12 — PWA & mobile optimization
- `frontend/manifest.webmanifest`, `frontend/sw.js` (caches only the static app shell — never API data, reports or secrets; posts an update notice), `frontend/icons/icon.svg`, `icon-192.png`, `icon-512.png` (locally drawn shield/"A" artwork, no third-party logo)

### Phase 13 — Testing & bug fixing
- `backend/tests/` — 54 pytest tests, all passing (details below). Bugs found and fixed during the build: missing `python-multipart` dependency; SQLite reserved word `references` in the schema; `ipaddress` IPv6-only attribute used for IPv4; pcap global-header struct layout

### Phase 14 — Documentation & deployment
- `README.md`, `LICENSE` (MIT, © 2026 ANNA AI Contributors), `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md` (1.0.0, 2026-12-10), `INSTALLATION.md`, `API_DOCUMENTATION.md`, `USER_GUIDE.md`, `ARCHITECTURE.md`
- `.gitignore`, `package.json`, `Dockerfile`, `docker-compose.yml`, `.env.example` (no real secrets), `.github/workflows/ci.yml`, `.github/ISSUE_TEMPLATE/{bug_report.md, feature_request.md, config.yml}`, `.github/PULL_REQUEST_TEMPLATE.md`

---

## What was tested — and the results

**Automated tests: 54 passed, 0 failed** (`pytest tests/ -q`, ~0.25 s)
- URL validation & SSRF: bad schemes, embedded credentials, localhost, loopback, RFC-1918 ranges, `[::1]`, `169.254.169.254` metadata, `metadata.google.internal` — all blocked; DNS-rebinding (hostname resolving to a private IP) blocked; redirect-to-private blocked, redirect-to-public allowed
- Header analysis: all-missing, all-present, CSP `frame-ancestors` equivalence
- Risk calculation: Minimal/Low/Medium/High level boundaries
- SSL hostname matching incl. wildcard rules
- Reports: JSON/CSV/PDF generated and content-verified; bad format rejected
- Assistant: offline EN + HI answers, topic fallback
- Lab: simulated labeling present on every example
- Integrations: authorization gates, ZAP honest unconfigured state, Metasploit lab-only, pcap parser on a hand-built 2-packet capture (DNS query + HTTP GET extracted correctly), garbage file rejected
- API (FastAPI TestClient, mocked network checks — no third-party site was ever contacted by tests): health, honest empty dashboard, confirmation gates, private/metadata target blocking, full scan → history → dashboard → PDF/JSON/CSV reports → delete flow, monitoring create/run/history/pause flow, integrations status, frontend served at `/`

**Live smoke test (uvicorn on port 8123, then shut down):**
- `GET /health` → `{"status":"ok", ...}` ✔
- `GET /` → 200, correct title; `/static/css/styles.css`, `/static/manifest.webmanifest`, `/static/sw.js`, `/docs` → 200 ✔
- `GET /api/dashboard` → honest all-zero stats on a fresh DB ✔
- `GET /api/lab/examples` → `simulated: true` ✔
- `POST /api/assistant` (Hindi DMARC question) → correct Hindi explanation from the offline KB ✔
- `POST /api/scans` against `169.254.169.254` → blocked with a clear SSRF error ✔
- `node --check` on both frontend JS files → syntax OK ✔

---

## Honest remaining limitations

1. **This build sandbox has restricted networking** (a fake-IP proxy resolver that maps public hostnames into the 198.18.0.0/15 benchmarking range, and outbound UDP/53 is blocked). Because ANNA AI's SSRF guard correctly treats those ranges as non-public, live scans of public websites could not be exercised from inside this sandbox, and direct DNS queries return resolver errors (which the DNS module surfaces honestly). On a normal machine with real DNS, the scanner/SSL/DNS modules perform real checks — their logic is fully covered by the mocked test suite. This is an environment limitation, not an app defect.
2. **Authentication is schema-ready but not enabled** (spec allowed "authentication-ready design"): the `users` table exists; v1 is a local/single-user tool. Do not expose it to the public internet without adding auth and HTTPS.
3. **OWASP ZAP** ships as a connector contract: ZAP itself is not bundled; with no daemon configured the API honestly reports `daemon_not_configured` and generates no findings.
4. **Nmap** runs only if `nmap` is installed on the server (it is not installed in this sandbox); otherwise the API returns an honest `not_installed` status.
5. **Monitoring** is on-demand/scheduled-by-caller by design — there is no background daemon claiming continuous monitoring. An external cron can call `POST /api/monitoring/{id}/run`.
6. **pcapng** files get file-level metadata only; full protocol distribution is implemented for classic pcap (export from Wireshark as pcap for deep analysis).
7. **Rate limiting** is a simple in-memory per-IP limiter (per spec's initial-version scope); a multi-process deployment should move it to a shared store.
8. **Frontend** uses the spec's allowed simpler alternative (modular vanilla HTML/CSS/JS, no build step) instead of React/TypeScript; the API is framework-agnostic if a React client is added later.
9. The AI provider mode was not exercised against a live provider (no API key available); its failure path is implemented to return a clear labeled error.

**No secrets, API keys or fake data exist anywhere in the project.** `.env` is git-ignored; only `.env.example` with empty values is included.
