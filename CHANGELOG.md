# Changelog

All notable changes to the ANNA AI Cybersecurity Platform will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

_Nothing yet._

## [1.0.0] - 2026-12-10

### Added

- **Dashboard** with aggregates computed from stored scans: scan totals, severity distribution (Critical / High / Medium / Low / Informational), recent activity and risk overview.
- **Website Security Scanner** with `quick`, `standard` and `detailed` profiles, protected by a dedicated validation/SSRF layer and requiring explicit authorization and scope confirmation before any scan runs.
- **SSL/TLS Analyzer** for certificate and protocol analysis: issuer, subject, validity and expiry, supported protocol versions and common TLS misconfigurations.
- **Security Headers Checker** evaluating `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and related response headers.
- **DNS Analyzer** for A, AAAA, MX, NS and TXT record lookups with DNS hygiene findings.
- **Network Information** view showing server-observed information about the caller's public IP connection.
- **Vulnerability Analyzer** for findings management: structured findings with severity, explanation, remediation guidance, filtering and status tracking, produced by a findings/risk engine.
- **AI Security Assistant**: offline, rule-based explainer answering security questions in English and Hindi (EN/HI), with an optional external AI provider configurable via environment variables (`ANNA_AI_AI_PROVIDER`, `ANNA_AI_AI_API_KEY`, `ANNA_AI_AI_API_BASE`, `ANNA_AI_AI_MODEL`).
- **Security Reports**: export any scan as a downloadable **PDF, JSON or CSV** report generated from stored findings.
- **Scan History** with search and filtering across all previously run scans.
- **Authorized Testing Lab** for learning with **clearly-labelled simulated data** — never presented as real scan results.
- **Monitoring**: create monitoring jobs for your own assets with selectable check types; run checks manually or on a schedule; pause and resume jobs; results stored per run.
- **Guarded optional integrations**, available only when the tools are installed locally:
  - Nmap — requires allowlist membership and authorization confirmation.
  - OWASP ZAP — passive scanning by default.
  - Wireshark — pcap **metadata** analysis only.
  - Metasploit — local lab only, defensive status/concepts.
  - Integration status endpoint reporting which tools are available.
- **Safety and security design**: SSRF protection blocking private/loopback/link-local targets, DNS-rebinding defence via re-validation of every redirect target, per-client rate limiting (default 30 requests/minute), bounded scan timeouts, and output escaping in the frontend.
- **FastAPI backend** on Python 3.12 with modular check modules, validation layer, findings/risk engine, report generation, assistant, integrations and monitoring; **SQLite** persistence (assets, authorizations, scans, findings, reports, monitoring jobs and results, audit logs, settings).
- **Single-page frontend** in modular vanilla HTML/CSS/JS with no build step, including light/dark theme toggle and EN/HI language toggle.
- **Progressive Web App (PWA)** support: installable on desktop and Android with an app manifest and offline shell caching.
- **Docker support**: `Dockerfile` (python:3.12-slim) and `docker-compose.yml` with a persistent data volume.
- **Project documentation**: README, installation guide, user guide, API documentation, architecture overview, contributing guide, security policy and code of conduct.
- **GitHub configuration**: CI workflow (pytest on Python 3.12 plus frontend sanity check), issue templates for bug reports and feature requests, and a pull request template with a safety checklist.
- Released under the **MIT License**.

[Unreleased]: https://github.com/<your-org>/anna-ai/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/<your-org>/anna-ai/releases/tag/v1.0.0
