# ANNA AI Cybersecurity Platform

**Intelligent Security. Open Knowledge. Safer Digital World.**

![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg)
![Status](https://img.shields.io/badge/Version-1.0.0-brightgreen.svg)
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-orange.svg)

ANNA AI is a **free, open-source (MIT) AI cybersecurity platform** for learning about and checking the security posture of websites and networks **you own or are authorized to test**. It combines real, honest security checks — website scanning, SSL/TLS analysis, security headers, DNS analysis and network information — with a findings and risk engine, downloadable reports, scheduled monitoring, and an offline, rule-based AI Security Assistant that explains security concepts in English and Hindi.

> **Honesty principle:** ANNA AI never fabricates scan results. Every finding comes from a real check that was actually performed. Data in the Authorized Testing Lab is **clearly labelled simulated** and is provided for learning only.

---

## Table of Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Requirements](#requirements)
- [Installation](#installation)
- [Setup](#setup)
- [Usage](#usage)
- [API Configuration (.env)](#api-configuration-env)
- [Project Structure](#project-structure)
- [Security Limitations](#security-limitations)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

---

## Features

- **Dashboard** — At-a-glance aggregates from your stored scans: totals, severity distribution, recent activity and risk trends.
- **Website Security Scanner** — Real checks against a target URL with three profiles (`quick`, `standard`, `detailed`). SSRF-protected and gated by an explicit authorization confirmation.
- **SSL/TLS Analyzer** — Certificate and protocol analysis for any host: issuer, validity, expiry, protocol versions and common misconfigurations.
- **Security Headers Checker** — Evaluates response headers such as `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy`.
- **DNS Analyzer** — Looks up A, AAAA, MX, NS, TXT and related records and flags common DNS hygiene issues.
- **Network Information** — Server-observed information about the caller's public IP connection.
- **Vulnerability Analyzer** — Findings management with severities **Critical / High / Medium / Low / Informational**, status tracking and filtering.
- **AI Security Assistant** — Offline, rule-based explainer in **English and Hindi (EN/HI)**. An optional external AI provider can be configured via environment variables; with no provider configured it works fully offline.
- **Security Reports** — Export scan results as **PDF, JSON or CSV** downloads.
- **Scan History** — Searchable, filterable history of all scans you have run.
- **Authorized Testing Lab** — A learning sandbox with **clearly-labelled simulated data**. Nothing in the lab is presented as a real scan result.
- **Monitoring** — Scheduled or manual real checks against your own assets, with pause/resume.
- **Guarded optional integrations** (only if the tools are installed locally):
  - **Nmap** — allowlist + authorization required.
  - **OWASP ZAP** — passive scanning by default.
  - **Wireshark** — pcap **metadata** analysis only (no payload inspection).
  - **Metasploit** — local lab only, defensive concepts/status; not an exploitation service.
- **PWA support** — Installable on desktop and Android, works as a single-page app with no build step.
- **Docker support** — One-command deployment with Docker / Docker Compose.

## Screenshots

> Screenshots are placeholders for now. Replace these with real captures of your running instance.

| Section | Screenshot |
| --- | --- |
| Dashboard | `docs/screenshots/dashboard.png` _(coming soon)_ |
| Website Security Scanner | `docs/screenshots/scanner.png` _(coming soon)_ |
| SSL/TLS Analyzer | `docs/screenshots/ssl-analyzer.png` _(coming soon)_ |
| AI Security Assistant | `docs/screenshots/assistant.png` _(coming soon)_ |

## Requirements

- **Python 3.12** (backend)
- **pip** and **venv** (standard with most Python installations)
- A modern web browser (frontend is vanilla HTML/CSS/JS — no Node.js or build step required)
- Optional: **Docker** and **Docker Compose** for container deployment
- Optional, for integrations only: Nmap, OWASP ZAP, Wireshark/tshark, Metasploit Framework installed locally

No paid services are required. The platform runs fully offline for its core checks and assistant (outbound network access is needed only to reach the targets you scan).

## Installation

### Option A — Local (venv + pip + uvicorn)

```bash
git clone https://github.com/<your-org>/anna-ai.git
cd anna-ai

# Create and activate a virtual environment
python3.12 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# Install backend dependencies
pip install -r backend/requirements.txt

# Configure environment
cp .env.example .env             # edit as needed; defaults work out of the box

# Run the server (from the backend directory)
cd backend
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Then open **http://localhost:8000** in your browser.

### Option B — Docker

```bash
git clone https://github.com/<your-org>/anna-ai.git
cd anna-ai
cp .env.example .env
docker compose up --build
```

Then open **http://localhost:8000**.

See [INSTALLATION.md](INSTALLATION.md) for detailed instructions, including Android PWA installation and troubleshooting.

## Setup

1. Copy `.env.example` to `.env`.
2. Review the values (see [API Configuration](#api-configuration-env) below). The defaults are safe for local use.
3. Start the server. On first run, the SQLite database is created automatically at the path set by `ANNA_AI_DATABASE_PATH`.
4. Open the app, visit **Settings** to choose your language (EN/HI) and theme, and you are ready to run your first scan.

## Usage

1. **Run a scan:** Open *Website Security Scanner*, enter a URL **you own or are authorized to test**, choose a profile (`quick`, `standard` or `detailed`), tick both the authorization and scope confirmations, and start the scan.
2. **Review findings:** Open the scan result or the *Vulnerability Analyzer* to see findings grouped by severity (Critical, High, Medium, Low, Informational) with explanations and remediation guidance.
3. **Ask the assistant:** Use the *AI Security Assistant* to ask questions such as "What is HSTS?" in English or Hindi.
4. **Download a report:** From a scan result or *Security Reports*, export PDF, JSON or CSV.
5. **Monitor an asset:** In *Monitoring*, create a job for your asset, choose check types, and run it manually or on a schedule.
6. **Learn safely:** Use the *Authorized Testing Lab* to explore concepts with simulated data.

Full walkthrough: [USER_GUIDE.md](USER_GUIDE.md). API reference: [API_DOCUMENTATION.md](API_DOCUMENTATION.md).

## API Configuration (.env)

Configuration is via environment variables (prefix `ANNA_AI_`). Copy `.env.example` to `.env`:

| Variable | Default | Description |
| --- | --- | --- |
| `ANNA_AI_HOST` | `0.0.0.0` | Host/interface the server binds to. |
| `ANNA_AI_PORT` | `8000` | Port the server listens on. |
| `ANNA_AI_DATABASE_PATH` | `data/anna_ai.db` | Path to the SQLite database file. |
| `ANNA_AI_AI_PROVIDER` | _(empty)_ | Optional AI provider name. Empty = offline rule-based assistant only. |
| `ANNA_AI_AI_API_KEY` | _(empty)_ | API key for the optional provider. Never commit a real key. |
| `ANNA_AI_AI_API_BASE` | _(empty)_ | Base URL for the optional provider. |
| `ANNA_AI_AI_MODEL` | _(empty)_ | Model name for the optional provider. |
| `ANNA_AI_SCAN_TIMEOUT_SECONDS` | `10` | Timeout for outbound scan requests. |
| `ANNA_AI_RATE_LIMIT_PER_MINUTE` | `30` | Per-client request rate limit. |

With `ANNA_AI_AI_PROVIDER` empty, the AI Security Assistant runs in **offline rule-based mode** — no data leaves your machine for assistant queries.

## Project Structure

```text
anna-ai/
├── backend/            # FastAPI application (Python 3.12), SQLite storage
├── frontend/           # Modular vanilla HTML/CSS/JS single-page app (no build step), PWA
├── .github/            # CI workflow, issue and PR templates
├── Dockerfile
├── docker-compose.yml
├── .env.example
├── README.md
├── INSTALLATION.md
├── USER_GUIDE.md
├── API_DOCUMENTATION.md
├── ARCHITECTURE.md
├── CONTRIBUTING.md
├── SECURITY.md
├── CODE_OF_CONDUCT.md
└── CHANGELOG.md
```

## Security Limitations

Please read these carefully — ANNA AI is an educational and defensive tool, not a guarantee of security:

- **Authorization is your responsibility.** Only scan systems you own or have explicit, written permission to test. The platform requires an authorization confirmation before scanning, but that confirmation does not grant you any rights you do not already have.
- **Scope of checks.** The built-in checks cover common web configuration issues (TLS, headers, DNS, basic web hygiene). They are **not** a substitute for a professional penetration test, a full vulnerability scan, or a security audit.
- **No fake results — and no magic either.** Findings reflect only what the checks actually observed at scan time. A clean result means "no issues found by these checks", not "this site is secure".
- **SSRF protections have limits.** The scanner blocks private/loopback/link-local targets and re-validates redirects, but you should still run the platform in an environment appropriate for a scanning tool and keep it updated.
- **Integrations are guarded and optional.** Nmap requires an allowlist and authorization; ZAP is passive by default; Wireshark integration analyses pcap metadata only; Metasploit integration is limited to a local lab, for defensive learning. None of these run unless the tools are installed and the guards pass.
- **Rate limiting is basic.** The built-in per-minute rate limit is a safety brake, not a full abuse-prevention system. Put a reverse proxy in front for public deployments.
- **Single-user design.** The default deployment has no multi-user account system. Do not expose an instance publicly without adding your own access controls.

See [SECURITY.md](SECURITY.md) for the vulnerability disclosure policy and the platform's safety design.

## Documentation

- [Installation Guide](INSTALLATION.md)
- [User Guide](USER_GUIDE.md)
- [API Documentation](API_DOCUMENTATION.md)
- [Architecture](ARCHITECTURE.md)
- [Changelog](CHANGELOG.md)

## Contributing

Contributions are welcome — code, documentation, translations and bug reports. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first, follow the [Code of Conduct](CODE_OF_CONDUCT.md), and respect the security-research ethics rules: **only test systems you own or are authorized to test.**

## License

Released under the **MIT License**. See [LICENSE](LICENSE) for the full text.

Copyright © 2026 ANNA AI Contributors.
