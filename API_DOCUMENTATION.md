# API Documentation — ANNA AI Cybersecurity Platform

Base URL (default local install): `http://localhost:8000`

- All request and response bodies are **JSON**, unless stated otherwise (report downloads and pcap upload).
- All timestamps are ISO 8601 UTC strings.
- Only scan or test systems **you own or are authorized to test**. Several endpoints enforce this with explicit confirmation fields and allowlists.

---

## Conventions

### Error format

All errors use a consistent JSON shape:

```json
{
  "error": {
    "code": "authorization_required",
    "message": "authorization_confirmed and scope_confirmed must both be true. Only scan systems you own or are authorized to test."
  }
}
```

Common HTTP status codes:

| Status | Meaning |
| --- | --- |
| `200` | Success. |
| `201` | Resource created (where applicable). |
| `400` | Invalid input (malformed URL, unsupported profile/format, missing fields). |
| `403` | Authorization/scope confirmation missing, target not on an allowlist, or target blocked by SSRF policy (private/loopback/link-local). |
| `404` | Resource not found (unknown scan/report/monitoring job id). |
| `429` | Rate limit exceeded — see [Rate limiting](#rate-limiting). |
| `502` | An upstream/target request failed (unreachable host, TLS error, timeout). |
| `500` | Unexpected server error. |

### Rate limiting

Requests are limited per client to **`ANNA_AI_RATE_LIMIT_PER_MINUTE`** requests per minute (default **30**). When exceeded, the API returns `429` with code `rate_limited`. Monitoring runs and scheduled checks count toward the target-safety limits as well — do not use the API to hammer third-party systems.

### Severity values

Findings use one of: `Critical`, `High`, `Medium`, `Low`, `Informational`.

---

## Health

### `GET /health`

Liveness check. No parameters.

**Response `200`:**

```json
{
  "status": "ok",
  "service": "anna-ai",
  "version": "1.0.0"
}
```

---

## Website Scans

### `POST /api/scans`

Create and run a website security scan. The target is validated by the SSRF layer (public `http`/`https` URLs only; private/loopback/link-local targets are blocked; redirect targets are re-validated).

**Request body:**

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `url` | string | yes | Target URL, e.g. `https://example.com`. |
| `name` | string | no | Friendly name for this scan/asset. |
| `profile` | string | yes | One of `quick`, `standard`, `detailed`. |
| `authorization_confirmed` | boolean | yes | Must be `true`: you confirm you own the target or are authorized to test it. |
| `scope_confirmed` | boolean | yes | Must be `true`: you confirm the target is in scope. |

```json
{
  "url": "https://example.com",
  "name": "My website",
  "profile": "standard",
  "authorization_confirmed": true,
  "scope_confirmed": true
}
```

**Response `201`:**

```json
{
  "id": 42,
  "url": "https://example.com",
  "name": "My website",
  "profile": "standard",
  "status": "completed",
  "created_at": "2026-12-10T05:30:00Z",
  "summary": {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 1,
    "informational": 3
  },
  "findings": [
    {
      "id": 301,
      "scan_id": 42,
      "title": "Missing Strict-Transport-Security header",
      "severity": "Medium",
      "category": "security-headers",
      "description": "The response did not include a Strict-Transport-Security header.",
      "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to HTTPS responses.",
      "evidence": "Header absent on GET https://example.com/"
    }
  ]
}
```

Results are always from checks actually performed — never fabricated.

### `GET /api/scans`

List scans, newest first.

**Response `200`:**

```json
{
  "scans": [
    {
      "id": 42,
      "url": "https://example.com",
      "name": "My website",
      "profile": "standard",
      "status": "completed",
      "created_at": "2026-12-10T05:30:00Z",
      "summary": { "critical": 0, "high": 1, "medium": 2, "low": 1, "informational": 3 }
    }
  ]
}
```

### `GET /api/scans/{id}`

Fetch one scan with its full findings. Returns `404` for an unknown id.

### `DELETE /api/scans/{id}`

Delete a scan and its findings/reports records. Returns `200` with `{ "deleted": true, "id": 42 }`, or `404` for an unknown id.

---

## Individual Analyzers

### `POST /api/ssl`

Analyze the SSL/TLS configuration of a host.

**Request body:**

```json
{ "host": "example.com" }
```

**Response `200`:**

```json
{
  "host": "example.com",
  "port": 443,
  "certificate": {
    "subject": "CN=example.com",
    "issuer": "Example CA",
    "valid_from": "2026-01-01T00:00:00Z",
    "valid_to": "2027-01-01T00:00:00Z",
    "days_remaining": 387,
    "expired": false
  },
  "protocols": { "TLSv1.2": true, "TLSv1.3": true, "TLSv1.0": false, "TLSv1.1": false },
  "findings": []
}
```

### `POST /api/headers`

Check the security response headers of a URL (SSRF-validated).

**Request body:**

```json
{ "url": "https://example.com" }
```

**Response `200`:**

```json
{
  "url": "https://example.com",
  "headers": {
    "content-security-policy": { "present": false, "value": null },
    "strict-transport-security": { "present": true, "value": "max-age=31536000" }
  },
  "findings": [
    {
      "title": "Missing Content-Security-Policy header",
      "severity": "Medium",
      "description": "No CSP header was present in the response.",
      "remediation": "Define a Content-Security-Policy appropriate for your site."
    }
  ]
}
```

### `POST /api/dns`

Analyze DNS records for a domain.

**Request body:**

```json
{ "domain": "example.com" }
```

**Response `200`:**

```json
{
  "domain": "example.com",
  "records": {
    "A": ["93.184.216.34"],
    "AAAA": [],
    "MX": [],
    "NS": ["a.iana-servers.net", "b.iana-servers.net"],
    "TXT": []
  },
  "findings": [
    {
      "title": "No SPF record found",
      "severity": "Low",
      "description": "No TXT record starting with v=spf1 was found for this domain.",
      "remediation": "Publish an SPF record if this domain sends email."
    }
  ]
}
```

### `GET /api/network/ip`

Returns information about the caller's public IP **as observed by the server**, plus any enrichment the server can perform. Note: server-side lookup may be limited — when ANNA AI runs locally or behind NAT/proxies, the observed address may be a private or proxy address, and geolocation/ISP enrichment may be unavailable. In that case the response says so rather than inventing data.

**Response `200`:**

```json
{
  "ip": "203.0.113.10",
  "observed_by": "server",
  "enrichment_available": false,
  "note": "Server-observed connection information only; enrichment unavailable in this deployment."
}
```

---

## Dashboard

### `GET /api/dashboard`

Aggregates computed **from stored scans** (totals, severity distribution, recent scans, monitoring status). If no scans exist, counts are zero — never placeholder data.

**Response `200`:**

```json
{
  "totals": { "scans": 12, "findings": 57, "assets": 4, "monitoring_jobs": 2 },
  "severity_distribution": { "critical": 1, "high": 6, "medium": 18, "low": 20, "informational": 12 },
  "recent_scans": [
    { "id": 42, "url": "https://example.com", "status": "completed", "created_at": "2026-12-10T05:30:00Z" }
  ]
}
```

---

## Reports

### `POST /api/reports/{scan_id}`

Generate and download a report for a completed scan. The report is generated from the scan's stored findings.

**Request body:**

```json
{ "format": "pdf" }
```

`format` must be one of `pdf`, `json`, `csv`.

**Response `200`:** a file download — `application/pdf`, `application/json` or `text/csv` respectively, with a `Content-Disposition: attachment` header. Returns `404` for an unknown `scan_id` and `400` for an unsupported format.

---

## Scan History

### `GET /api/history`

Search and filter scan history.

**Query parameters (all optional):**

| Parameter | Description |
| --- | --- |
| `q` | Free-text search over URL and scan name. |
| `profile` | Filter by `quick`, `standard` or `detailed`. |
| `status` | Filter by scan status, e.g. `completed`. |
| `from`, `to` | ISO 8601 date bounds on `created_at`. |

**Response `200`:**

```json
{
  "results": [
    { "id": 42, "url": "https://example.com", "name": "My website", "profile": "standard", "status": "completed", "created_at": "2026-12-10T05:30:00Z" }
  ],
  "count": 1
}
```

---

## AI Security Assistant

### `POST /api/assistant`

Ask the AI Security Assistant a security question. By default this uses the **offline rule-based explainer** — no data leaves the server. If an external provider is configured via environment variables, it may be used instead.

**Request body:**

```json
{ "question": "What is HSTS and why does it matter?", "lang": "en" }
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `question` | string | yes | The question to explain. |
| `lang` | string | no | `en` (default) or `hi`. |

**Response `200`:**

```json
{
  "question": "What is HSTS and why does it matter?",
  "lang": "en",
  "mode": "offline",
  "answer": "HTTP Strict Transport Security (HSTS) is a response header that tells browsers to only connect to a site over HTTPS...",
  "related_topics": ["SSL/TLS Analyzer", "Security Headers Checker"]
}
```

`mode` is `offline` when the rule-based explainer answered, or the configured provider name otherwise.

---

## Authorized Testing Lab

### `GET /api/lab/examples`

List the lab's learning examples. **All lab data is simulated and labelled as such** in every response and in the UI; it is never mixed with real scan results.

**Response `200`:**

```json
{
  "simulated": true,
  "examples": [
    {
      "id": "weak-tls-example",
      "title": "Example: outdated TLS configuration",
      "simulated": true,
      "description": "A simulated finding set showing what an outdated TLS configuration report looks like, for learning purposes."
    }
  ]
}
```

---

## Monitoring

### `POST /api/monitoring`

Create a monitoring job for an asset you own. Jobs run **real checks** (the same validated checks as scans), manually or on schedule.

**Request body:**

```json
{
  "asset": "https://example.com",
  "check_types": ["availability", "ssl", "headers"],
  "schedule": "daily",
  "authorization_confirmed": true
}
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `asset` | string | yes | Asset URL to monitor. |
| `check_types` | array of string | yes | Checks to run, e.g. `availability`, `ssl`, `headers`, `dns`. |
| `schedule` | string | no | e.g. `manual`, `daily`, `weekly` (deployment-dependent). |
| `authorization_confirmed` | boolean | yes | Must be `true` for your own/authorized assets. |

**Response `201`:** the created job, including its `id` and `status: "active"`.

### `GET /api/monitoring`

List monitoring jobs with their latest result summary.

### `POST /api/monitoring/{id}/run`

Run a job's checks now. Returns the run result with any findings. `404` for an unknown id.

### `POST /api/monitoring/{id}/pause`

Pause a job so scheduled runs stop (manual runs may also be blocked while paused, per deployment). Returns the job with `status: "paused"`. `404` for an unknown id.

---

## Integrations (Guarded, Optional)

Integrations only work when the corresponding tool is installed on the server. All of them are guarded; none of them turn ANNA AI into an attack tool.

### `GET /api/integrations/status`

Report availability of each optional integration.

**Response `200`:**

```json
{
  "integrations": {
    "nmap": { "available": false },
    "zap": { "available": false },
    "wireshark": { "available": false },
    "metasploit": { "available": false }
  }
}
```

### `POST /api/integrations/nmap`

Run a limited Nmap check. The target must be on the configured **allowlist** **and** the request must include authorization confirmation; otherwise the API returns `403`.

**Request body:**

```json
{ "target": "192.0.2.10", "authorization_confirmed": true }
```

### `POST /api/integrations/zap`

Run an OWASP ZAP check against a URL you own/are authorized to test. **Passive by default** — no active attack payloads are sent unless a deployment explicitly enables and authorizes more.

**Request body:**

```json
{ "url": "https://example.com", "authorization_confirmed": true }
```

### `POST /api/integrations/wireshark/analyze`

Upload a pcap file (`multipart/form-data`, field `file`) for **metadata-only** analysis: packet counts, protocols, endpoints and timing summaries. Payload contents are not inspected, extracted or returned.

**Response `200`:**

```json
{
  "file": "capture.pcap",
  "packets": 1280,
  "protocols": { "TCP": 900, "UDP": 300, "ICMP": 80 },
  "note": "Metadata analysis only."
}
```

### `POST /api/integrations/metasploit/check`

**Local lab only, defensive.** Returns the local Metasploit installation's status and explains defensive concepts (for example, what a class of vulnerability means and how to remediate it). It does not run exploits against targets.

**Request body:**

```json
{ "topic": "eternalblue-remediation" }
```

**Response `200`:**

```json
{
  "lab_only": true,
  "metasploit_available": false,
  "topic": "eternalblue-remediation",
  "guidance": "Defensive guidance and remediation concepts for your local lab environment..."
}
```

---

## Notes

- Endpoint availability of integrations depends on locally installed tools — check `GET /api/integrations/status` first.
- The API never returns fabricated data: empty results are returned as empty, unavailable enrichment is reported as unavailable, and simulated lab data is always flagged with `"simulated": true`.
