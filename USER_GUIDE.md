# User Guide — ANNA AI Cybersecurity Platform

**Intelligent Security. Open Knowledge. Safer Digital World.**

This guide walks through every section of ANNA AI, how to run a scan, read findings, download reports, use the lab, set up monitoring, and personalize the app.

> **Golden rule:** Only scan or test websites and systems **you own or are explicitly authorized to test**. ANNA AI will ask you to confirm this before every scan.

---

## Getting Around

ANNA AI is a single-page app. Use the sidebar/navigation to move between its 16 sections; the page never needs a full reload. Two controls are always available:

- **Language toggle (EN/HI):** Switches the interface — and the AI Security Assistant — between English and Hindi.
- **Theme toggle:** Switches between light and dark themes. Your choice is remembered.

---

## The 16 Sections

### 1. Dashboard

Your security overview. It shows aggregates from your **stored scans**: total scans, findings by severity (Critical, High, Medium, Low, Informational), recent scan activity and active monitoring jobs. On a fresh install it is honestly empty — run your first scan to populate it.

### 2. Website Security Scanner

Runs real security checks against a URL. See [How to run a scan](#how-to-run-a-scan) below. Profiles:

- **Quick** — fast, essential checks (reachability, TLS basics, key headers).
- **Standard** — the recommended balance: full header, TLS and common web hygiene checks.
- **Detailed** — the most thorough built-in checks; takes longest.

### 3. SSL/TLS Analyzer

Enter a host (for example `example.com`) to inspect its certificate: issuer, validity dates, days until expiry, supported TLS versions, and findings such as an expired certificate or an outdated protocol still being enabled.

### 4. Security Headers Checker

Enter a URL to evaluate its HTTP security response headers — `Content-Security-Policy`, `Strict-Transport-Security` (HSTS), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and more — with a plain-language explanation of what each missing header means.

### 5. DNS Analyzer

Enter a domain to look up its A, AAAA, MX, NS and TXT records and review DNS hygiene findings, such as missing SPF/DMARC-style records for email-sending domains.

### 6. Network Information

Shows information about **your** connection's public IP as observed by the ANNA AI server. If ANNA AI runs on your own machine or local network, enrichment (such as ISP/geolocation) may be limited — the section will say so rather than guess.

### 7. Vulnerability Analyzer

Browse and manage findings across all your scans. Filter by severity, category or scan; open a finding to read its description, evidence and remediation steps; and track what you have fixed. See [Reading findings and severities](#reading-findings-and-severities).

### 8. AI Security Assistant

Ask security questions in plain language — "What is a CSP header?", "SQL injection kya hota hai?" — in **English or Hindi**. By default the assistant runs **offline** using a rule-based knowledge base, so it works with no internet and no API key. If an administrator has configured an external AI provider in `.env`, answers may come from that provider instead (the response indicates the mode).

### 9. Security Reports

Generate a downloadable report for any completed scan in **PDF, JSON or CSV** format. PDF suits sharing with people; JSON suits tools and automation; CSV suits spreadsheets and tracking fixes.

### 10. Scan History

A searchable list of everything you have scanned. Filter by text, profile, status or date, reopen any past result, compare with newer scans, or delete scans you no longer need.

### 11. Authorized Testing Lab

A safe learning sandbox. The lab contains **simulated** examples — sample findings, sample configurations and guided concepts — so you can learn what reports and vulnerabilities look like **without touching any real system**. Everything in the lab is clearly labelled **SIMULATED** and is never mixed with your real scan results.

### 12. Monitoring

Set up recurring or manual **real checks** on your own assets (availability, SSL, headers, DNS). See [Setting up monitoring](#setting-up-monitoring).

### 13. Settings

Your preferences: language (EN/HI), theme, and deployment-level options exposed by your instance (for example, default scan profile). Integration availability is shown here via the integrations status.

### 14. About

What ANNA AI is, its version, its honesty principle (no fake results, ever; lab data labelled simulated), its MIT license, and credits to ANNA AI Contributors.

### 15. Documentation

Built-in links and summaries of the project documentation: installation, this user guide, API documentation and architecture notes.

### 16. Help and Support

Where to get help: troubleshooting pointers, how to report a bug (GitHub issue templates), how to request a feature, and — for security vulnerabilities in ANNA AI itself — the responsible disclosure route described in `SECURITY.md`. **Do not** report vulnerabilities in public issues.

---

## How to Run a Scan

1. Open **Website Security Scanner**.
2. Enter the target URL (for example `https://your-website.example`) — it must be a site you own or are authorized to test.
3. Optionally give the scan a friendly **name**.
4. Choose a profile: **Quick**, **Standard** or **Detailed**.
5. Tick **both** confirmation boxes: that you are **authorized** to test this target, and that the target is **in scope**. The scan will not start without both — this is a deliberate safety feature.
6. Click **Start Scan** and wait for the checks to complete (respect the timeout — slow targets may return partial results with an explanation).
7. Review the results summary and findings, then optionally download a report.

> ANNA AI blocks scans of private, loopback and internal network addresses (SSRF protection). If your scan is refused for this reason, scan the site's public address instead.

## Reading Findings and Severities

Each finding includes a **title**, **severity**, **category**, a plain-language **description**, the **evidence** the check actually observed, and **remediation** steps.

| Severity | Meaning | Suggested action |
| --- | --- | --- |
| **Critical** | Severe issue with direct security impact. | Fix immediately. |
| **High** | Serious weakness that should be addressed urgently. | Fix as soon as possible. |
| **Medium** | Real weakness with more limited or conditional impact. | Plan a fix soon. |
| **Low** | Minor weakness or hardening opportunity. | Fix in normal maintenance. |
| **Informational** | Observation, not a vulnerability — useful context. | Review; no action may be needed. |

A scan with **no findings** means these checks found nothing to report — it is not a guarantee that a site is perfectly secure. ANNA AI never invents findings to fill a report.

## Downloading Reports

1. Open a completed scan (from the scanner result, **Scan History**, or **Vulnerability Analyzer**), or go to **Security Reports**.
2. Choose the scan and a format: **PDF**, **JSON** or **CSV**.
3. Click **Download**. The file is generated from the stored findings of that scan.

## Using the Lab

1. Open **Authorized Testing Lab**.
2. Browse the example list — every item is marked **SIMULATED**.
3. Open an example to explore sample findings and explanations, and use the **AI Security Assistant** alongside it to ask follow-up questions.
4. Remember: lab content teaches concepts. It is **not** a result for any real website, and it never appears in your Dashboard or History as a real scan.

## Setting Up Monitoring

1. Open **Monitoring** and click **New Monitoring Job**.
2. Enter the **asset URL** (your own site) and confirm you are authorized to check it.
3. Choose the **check types**: availability, SSL, headers and/or DNS.
4. Choose a **schedule** (or leave it manual-only, depending on your deployment).
5. Save. Use **Run Now** (`run`) to execute the checks immediately and see real results.
6. Use **Pause** to stop scheduled runs without deleting the job; resume when ready.

Monitoring performs the same honest, real checks as the scanner — if a check cannot be completed, the result says so.

## Installing ANNA AI as an App (PWA)

**Android (Chrome):**

1. Open ANNA AI in Chrome on your phone.
2. Tap **⋮ → Add to Home screen** (or **Install app** when prompted).
3. Confirm — ANNA AI now launches from your home screen like a native app.

**Desktop (Chrome/Edge):** Click the install icon in the address bar and confirm.

The PWA caches the app shell for fast loading; scan data always comes live from your ANNA AI server.

---

## Tips

- Start with a **Standard** scan of your own site, fix **Critical/High** findings first, then re-scan to verify.
- Use the **Assistant in Hindi** if that is easier — toggle **HI** at any time.
- Keep ANNA AI updated, and read `SECURITY.md` before exposing an instance beyond your own network — the default deployment is single-user and has no built-in login system.
