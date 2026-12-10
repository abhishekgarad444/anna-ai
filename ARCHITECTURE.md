# Architecture — ANNA AI Cybersecurity Platform

This document describes how ANNA AI is built: the FastAPI backend modules, the SQLite data model, the single-page frontend, the security design, the data honesty principles, and deployment.

---

## Overview

```text
┌──────────────────────────────────────────────────────────────┐
│  Browser / PWA                                               │
│  Modular vanilla HTML/CSS/JS single-page app (no build step) │
└───────────────────────────┬──────────────────────────────────┘
                            │ JSON over HTTP (same origin)
┌───────────────────────────▼──────────────────────────────────┐
│  FastAPI backend (Python 3.12)                               │
│                                                              │
│  API routes ──► Validation / SSRF layer ──► Checks modules   │
│                     │                           │            │
│                     │                    Findings/Risk engine│
│                     │                           │            │
│                     ├─► Reports (PDF/JSON/CSV)  ▼            │
│                     ├─► AI Assistant (offline rules /        │
│                     │     optional provider)                 │
│                     ├─► Monitoring (scheduled/manual checks) │
│                     └─► Integrations (Nmap/ZAP/Wireshark/    │
│                           Metasploit — guarded, optional)    │
└───────────────────────────┬──────────────────────────────────┘
                            │
                     SQLite database
```

Design goals: small, auditable, dependency-light, fully runnable offline (except the targets being checked), and **honest by construction** — results only ever come from checks that actually ran.

---

## Backend (FastAPI, Python 3.12)

The backend is a modular FastAPI application (`backend/app/`). Each module has one responsibility, so security-sensitive code (especially outbound requests) is easy to audit.

| Area | Responsibility |
| --- | --- |
| **API routes** | Thin HTTP layer: parse/validate request models, call services, return structured JSON or file downloads. No business logic in routes. |
| **Validation / SSRF layer** | The *only* path through which user-supplied URLs/hosts reach the network. Enforces scheme allowlist, host/IP policy, redirect re-validation, timeouts and response-size bounds (see [Security Design](#security-design)). |
| **Checks modules** | One module per check family: website scan profiles (quick/standard/detailed), SSL/TLS analysis, security headers, DNS analysis, network information. Each check returns structured observations — it never invents data when a check cannot be performed; it returns an explicit error/unavailable result. |
| **Findings / risk engine** | Converts check observations into findings with severity (Critical / High / Medium / Low / Informational), category, description, evidence and remediation, and computes per-scan summaries and dashboard aggregates. |
| **Reports** | Renders a stored scan's findings to **PDF, JSON or CSV** downloads. Reports are generated from the database only — never by re-running or fabricating checks. |
| **AI Assistant** | Offline, rule-based explainer with a curated EN/HI knowledge base matched against the question. If `ANNA_AI_AI_PROVIDER` and related env vars are configured, an external provider adapter may answer instead; the response reports which mode answered. |
| **Monitoring** | Persists monitoring jobs and runs the same validated checks on schedule or on demand (`run`), storing each run's results; jobs can be paused. |
| **Integrations** | Guarded adapters for locally installed tools. Each adapter first checks availability (exposed via `GET /api/integrations/status`) and enforces its guard: Nmap = allowlist + authorization; ZAP = passive by default; Wireshark = pcap **metadata** only; Metasploit = local lab only, defensive status/concepts. |
| **Rate limiting** | Per-client request limiting middleware (default 30 requests/minute, configurable) applied across the API. |
| **Audit logging** | Security-relevant actions (scan creation with its authorization record, integration invocations, monitoring changes) are written to `audit_logs`. |

### Request flow for a scan

1. `POST /api/scans` validates the request model, including `authorization_confirmed` and `scope_confirmed` — both must be `true`.
2. The validation/SSRF layer resolves and vets the target URL.
3. The checks modules for the chosen profile run through the validated fetcher, with bounded timeouts.
4. The findings/risk engine turns observations into findings; the scan, its authorization record and its findings are stored in SQLite.
5. The stored result is returned — the same data that reports and history later read.

---

## Data Model (SQLite)

SQLite is the single datastore — no external database server. The database file path is configured by `ANNA_AI_DATABASE_PATH`. Schema overview:

| Table | Purpose / key fields |
| --- | --- |
| `assets` | Known targets: id, name, url/host, created_at. |
| `authorizations` | Proof-of-confirmation records for scans/integration runs: id, asset/scan reference, authorization_confirmed, scope_confirmed, confirmed_at. |
| `scans` | Scan runs: id, asset_id, url, profile (`quick`/`standard`/`detailed`), status, created_at, completed_at, summary counts. |
| `findings` | Individual findings: id, scan_id, title, severity, category, description, evidence, remediation, status. |
| `reports` | Generated report records: id, scan_id, format (`pdf`/`json`/`csv`), created_at, storage reference. |
| `monitoring_jobs` | Monitoring configuration: id, asset reference, check_types, schedule, status (`active`/`paused`), created_at. |
| `monitoring_results` | One row per monitoring run: id, job_id, run_at, status, result summary/findings reference. |
| `audit_logs` | Append-only audit trail: id, timestamp, action, actor/context, details. |
| `settings` | Key/value deployment and preference settings (e.g. language/theme defaults, lab configuration). |

Relationships: `scans` belong to `assets`; `findings` and `reports` belong to `scans`; `monitoring_results` belong to `monitoring_jobs`; `authorizations` are recorded alongside the actions they approved.

---

## Frontend (SPA)

- **Stack:** modular vanilla **HTML/CSS/JS** — no framework, no bundler, **no build step**. Files under `frontend/` are served directly by the backend (and can be previewed with any static server).
- **Structure:** a single-page shell with one module per section (Dashboard, Scanner, SSL, Headers, DNS, Network, Vulnerability Analyzer, Assistant, Reports, History, Lab, Monitoring, Settings, About, Documentation, Help and Support). Client-side routing switches sections without page reloads; each module calls the JSON API and renders results.
- **PWA:** a web app manifest and service worker cache the app shell for installability and fast/offline shell loading on desktop and Android. API data is always fetched live and never cached as if it were fresh.
- **Theming & i18n:** CSS-variable-driven light/dark themes with a theme toggle; a language toggle switching UI strings and assistant language between **English and Hindi (EN/HI)**.
- **Safety in the UI:** all dynamic data (which largely originates from scanned third-party sites) is treated as untrusted and **escaped before DOM insertion**; the scan form cannot submit until both authorization checkboxes are ticked.

---

## Security Design

### SSRF protection

- Scheme allowlist: only `http` and `https` targets are fetched.
- Hostnames are resolved before fetching; targets resolving to **private, loopback, link-local or reserved** ranges are blocked.
- **DNS-rebinding defence:** redirects are handled manually and **every redirect target is re-resolved and re-validated** against the same policy before being fetched, so a public URL cannot redirect the scanner to an internal service, and a hostname cannot change its answer between validation and fetch without being re-checked.
- Bounded behaviour: configurable timeout (`ANNA_AI_SCAN_TIMEOUT_SECONDS`, default 10s), bounded redirect count and bounded response size.

### Authorization gates

- Scan creation requires explicit `authorization_confirmed` **and** `scope_confirmed`; monitoring creation requires authorization confirmation; integration endpoints add their own guards (Nmap allowlist, ZAP passive default, Metasploit lab-only).
- Confirmations are persisted in `authorizations` and significant actions are written to `audit_logs`.

### Rate limiting

- Per-client limit (default **30 requests/minute**, `ANNA_AI_RATE_LIMIT_PER_MINUTE`) returns `429` when exceeded, protecting both the platform and target sites.

### Output escaping & content handling

- The frontend escapes all dynamic output (defence against XSS via malicious scan-target content).
- Report files are generated server-side from stored, structured findings — target-controlled strings are data, never markup/code executed by the platform.
- Uploaded pcap files are parsed for **metadata only** and are size-bounded.

### Secrets

- Configuration and the optional AI provider key come from environment variables only; `.env` is git-ignored; no secrets are stored in SQLite or returned by the API.

---

## Data Honesty Principles

1. **No fake scan results — ever.** A finding exists only because a check ran and observed it. Empty results are returned as empty; failed checks are reported as failed/unavailable with a reason.
2. **Simulated data is quarantined and labelled.** The Authorized Testing Lab's examples are stored and served separately from real scans, flagged `simulated: true` in the API and labelled **SIMULATED** in the UI. Lab content never feeds the Dashboard, History or Reports.
3. **Aggregates are computed, not invented.** The Dashboard is calculated from stored scans and findings; a fresh install shows zeros.
4. **Enrichment is honest about limits.** For example, Network Information returns server-observed data and explicitly reports when enrichment is unavailable (local/NAT deployments) instead of guessing.
5. **Assistant answers declare their mode.** Responses state whether they came from the offline rule-based explainer or a configured external provider.

---

## Deployment

- **Local:** Python 3.12 venv, `pip install -r backend/requirements.txt`, `uvicorn app.main:app --host 0.0.0.0 --port 8000` from `backend/`. The FastAPI app serves both the API and the frontend SPA.
- **Docker:** `Dockerfile` based on `python:3.12-slim` installs `backend/requirements.txt`, copies backend and frontend, exposes port **8000** and runs uvicorn. `docker-compose.yml` defines the single `anna-ai` service, loads `.env`, and mounts a volume so the SQLite database persists.
- **Configuration:** entirely via `ANNA_AI_*` environment variables (see `INSTALLATION.md` / `.env.example`).
- **Scaling posture:** ANNA AI is designed as a single-user / small-team, single-instance tool. SQLite and the built-in rate limiter match that posture; for public or multi-user deployment, place it behind an authenticated reverse proxy and review `SECURITY.md`.
