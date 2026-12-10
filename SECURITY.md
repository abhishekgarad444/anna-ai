# Security Policy

## Reporting a Vulnerability

The ANNA AI team takes the security of this platform seriously. If you believe you have found a security vulnerability in ANNA AI, please report it responsibly.

**How to report:**

- Use GitHub's **private vulnerability reporting** for this repository (Security tab → "Report a vulnerability"), **or**
- Contact the maintainers privately through the contact link configured in `.github/ISSUE_TEMPLATE/config.yml`.

**Please do not:**

- Open a public GitHub issue for a vulnerability.
- Disclose the vulnerability publicly before it has been addressed.
- Test the vulnerability against systems you do not own or are not authorized to test.

**Please include, where possible:**

- A clear description of the vulnerability and its potential impact.
- Steps to reproduce (proof of concept against your own local instance or test target).
- The affected version / commit and your environment (OS, Python version, Docker or local install).
- Any suggested remediation, if you have one.

**What to expect:**

- We aim to acknowledge a report within **7 days**.
- We will work with you to understand and validate the issue, and keep you informed of remediation progress.
- We aim to release a fix as quickly as the severity allows, and will credit reporters in the release notes unless they prefer to remain anonymous.
- Please give us a reasonable opportunity to remediate before any public disclosure (coordinated disclosure). We will not take legal action against researchers who act in good faith and follow this policy.

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.0.x (latest) | ✅ Yes |
| < 1.0 (pre-release) | ❌ No |

Security fixes are applied to the latest release. Users should always run the newest version.

## Scope

**In scope:**

- The ANNA AI backend (FastAPI application), including its validation/SSRF layer, checks, findings/risk engine, reports, assistant, monitoring and integrations code.
- The ANNA AI frontend (SPA) as shipped in this repository.
- The Docker / Docker Compose configuration shipped in this repository.

**Out of scope:**

- Vulnerabilities in third-party tools ANNA AI can optionally integrate with (Nmap, OWASP ZAP, Wireshark, Metasploit) — report those to their respective projects.
- Findings that ANNA AI *reports about a target you scanned* — those are the product working as intended, not vulnerabilities in ANNA AI.
- Social engineering, physical attacks, and denial-of-service testing against infrastructure you do not own.
- Instances deployed and modified by third parties (report deployment-specific issues to the operator of that instance).

## Responsible Disclosure

We follow coordinated disclosure: report privately, allow reasonable time for a fix, and disclose publicly only after a fix is available or by mutual agreement. Good-faith research that follows this policy and the ethics rules in [CONTRIBUTING.md](CONTRIBUTING.md) is welcome.

**Ethics reminder:** Only test systems you own or are authorized to test. Unauthorized scanning or testing may be illegal in your jurisdiction, regardless of intent.

---

## The Platform's Own Safety Design

ANNA AI is a security tool, so it is designed to be safe to run and hard to misuse:

### Authorization checks

- Creating a website scan requires **both** `authorization_confirmed` and `scope_confirmed` to be explicitly set to `true` in the API request (and ticked in the UI). Requests without them are rejected.
- Guarded integrations repeat this pattern: Nmap additionally requires the target to be on a configured **allowlist**.

### SSRF protection

- All user-supplied URLs/hosts are validated before any outbound request: scheme allowlist (`http`/`https` only), hostname parsing, and DNS resolution checks.
- Targets resolving to **private, loopback, link-local or reserved IP ranges are blocked** for scanning.
- **DNS-rebinding defence:** redirects are followed manually and **every redirect target is re-validated** against the same policy before it is fetched, so a public URL cannot bounce the scanner to an internal address.
- Outbound requests use a bounded timeout (`ANNA_AI_SCAN_TIMEOUT_SECONDS`, default 10s) and bounded response sizes.

### Rate limiting

- A per-client rate limit (`ANNA_AI_RATE_LIMIT_PER_MINUTE`, default 30 requests/minute) protects both the platform and scanned targets from abusive request volumes.

### Safe output and data handling

- The frontend escapes dynamic output before DOM insertion to prevent XSS through scan data (target sites control much of the content being displayed, so it is always treated as untrusted).
- Reports are generated from stored findings only — the platform **never fabricates results**. Authorized Testing Lab content is simulated and **clearly labelled as simulated** everywhere it appears.
- Secrets are read from environment variables only (`.env` is git-ignored); no credentials are stored in the database or the repository.
- Wireshark integration analyses **pcap metadata only**; Metasploit integration is restricted to a **local lab** and defensive concepts/status — ANNA AI is not an exploitation service.

### Deployment guidance

- The default deployment is single-user and has no built-in multi-user authentication. If you expose an instance beyond your own machine/network, place it behind your own authenticated reverse proxy, keep `.env` secrets private, and keep the software updated.
