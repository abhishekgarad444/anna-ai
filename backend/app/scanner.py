"""Website security scanner + findings/risk engine (spec sections 5 & 10).

All checks are real and non-destructive: HTTP(S) fetch, TLS inspection,
header analysis and public DNS lookups. Findings are derived only from
observed evidence — nothing is invented.
"""
import uuid
from urllib.parse import urlparse

from . import checks
from .db import now_iso
from .security import validate_url

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]
SEVERITY_WEIGHTS = {"Critical": 40, "High": 25, "Medium": 12, "Low": 5, "Informational": 1}

HEADER_SEVERITY = {
    "content-security-policy": "Medium",
    "strict-transport-security": "Medium",
    "x-content-type-options": "Low",
    "x-frame-options": "Low",
    "referrer-policy": "Low",
    "permissions-policy": "Informational",
    "cross-origin-resource-policy": "Informational",
}


def _finding(title, description, asset, severity, confidence, evidence,
             method, impact, fix, references=""):
    return {
        "finding_uid": "ANNA-" + uuid.uuid4().hex[:10].upper(),
        "title": title,
        "description": description,
        "asset": asset,
        "severity": severity,
        "confidence": confidence,
        "evidence": evidence,
        "detection_method": method,
        "discovered_at": now_iso(),
        "business_impact": impact,
        "recommended_fix": fix,
        "references": references,
        "verification_status": "Open",
    }


def risk_summary(findings: list[dict]) -> dict:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    score = sum(SEVERITY_WEIGHTS[s] * counts[s] for s in SEVERITY_ORDER)
    if counts["Critical"] > 0 or score >= 60:
        level = "High"
    elif score >= 25:
        level = "Medium"
    elif score > 0:
        level = "Low"
    else:
        level = "Minimal"
    return {"counts": counts, "weighted_score": score, "overall_risk": level}


def run_website_scan(url: str, profile: str = "standard") -> dict:
    """Execute a real website assessment. Returns results + findings."""
    url = validate_url(url)
    host = urlparse(url).hostname
    results: dict = {"target_url": url, "host": host, "profile": profile}

    # --- HTTP/HTTPS fetch -------------------------------------------------
    fetch = checks.safe_fetch(url)
    results["http"] = {
        "status_code": fetch["status_code"],
        "final_url": fetch["final_url"],
        "redirect_chain": fetch["redirect_chain"],
        "response_time_ms": fetch["response_time_ms"],
        "server_header": fetch["server_header"],
    }
    findings: list[dict] = []

    is_https_final = fetch["final_url"].startswith("https://")
    if url.startswith("http://") and not is_https_final:
        findings.append(_finding(
            "Site does not redirect HTTP to HTTPS",
            "The site was requested over plain HTTP and did not redirect to HTTPS, so traffic can be read or modified in transit.",
            url, "High", "High",
            f"Requested {url}; final URL {fetch['final_url']} with status {fetch['status_code']}.",
            "HTTP request with redirect observation",
            "Users' data can be intercepted on untrusted networks.",
            "Redirect all HTTP traffic to HTTPS (301) and enable HSTS after HTTPS is fully working.",
            "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
        ))
    if fetch["server_header"]:
        findings.append(_finding(
            "Server technology disclosed in response header",
            "The Server response header reveals server software information, which helps attackers fingerprint the stack. This is informational exposure, not a vulnerability by itself.",
            url, "Informational", "High",
            f"Server: {fetch['server_header']}",
            "HTTP response header inspection",
            "Minor information disclosure that can aid targeted attacks.",
            "Remove or genericize the Server header where your platform allows it.",
            "",
        ))

    # --- Security headers ---------------------------------------------------
    header_results = checks.analyze_headers(fetch["headers"])
    results["headers"] = header_results
    for h in header_results:
        if h["status"] == "missing":
            sev = HEADER_SEVERITY.get(h["header"], "Low")
            findings.append(_finding(
                f"Missing security header: {h['header']}",
                h["risk_explanation"] + " A missing header is a hardening gap; it is not automatically exploitable on its own.",
                url, sev, "High",
                f"Header '{h['header']}' was not present in the response from {fetch['final_url']}.",
                "HTTP response header inspection",
                h["why_it_matters"],
                h["recommendation"],
                h["reference"],
            ))

    # --- SSL/TLS (detailed profile, or whenever final URL is https) ---------
    if is_https_final or profile in ("standard", "detailed"):
        ssl_res = checks.check_ssl(host)
        results["ssl"] = ssl_res
        if not ssl_res.get("valid"):
            findings.append(_finding(
                "TLS certificate problem",
                "The site's TLS certificate could not be validated. Browsers will warn users or block the connection.",
                url, "High", "High",
                str(ssl_res.get("error")),
                "TLS handshake and certificate validation (Python ssl)",
                "Loss of user trust, browser warnings, possible connection failures.",
                "Renew or correctly install a certificate from a trusted CA, including the full chain. " + _ssl_remediation(ssl_res),
                "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
            ))
        else:
            days = ssl_res.get("days_remaining")
            if days is not None and days < 0:
                findings.append(_finding(
                    "TLS certificate has expired",
                    "The certificate expiry date has passed.",
                    url, "Critical", "High",
                    f"Certificate expired; valid_to={ssl_res.get('valid_to')}.",
                    "TLS certificate inspection",
                    "Browsers block or strongly warn users; traffic trust is lost.",
                    "Renew the certificate immediately and automate renewal (e.g. ACME).",
                    "",
                ))
            elif days is not None and days <= 30:
                findings.append(_finding(
                    "TLS certificate expires soon",
                    f"The certificate expires in {days} day(s).",
                    url, "Medium", "High",
                    f"valid_to={ssl_res.get('valid_to')}; days_remaining={days}.",
                    "TLS certificate inspection",
                    "Expiry without renewal causes outages and browser warnings.",
                    "Renew the certificate now and enable auto-renewal with expiry alerts.",
                    "",
                ))
            if ssl_res.get("hostname_match") is False:
                findings.append(_finding(
                    "Certificate hostname mismatch",
                    "The certificate does not cover the hostname being accessed.",
                    url, "High", "High",
                    f"Subject: {ssl_res.get('subject')}; SANs: {ssl_res.get('subject_alt_names')}",
                    "TLS certificate inspection",
                    "Browsers show name-mismatch errors and users cannot trust the connection.",
                    "Issue a certificate that includes this hostname in its Subject Alternative Names.",
                    "",
                ))
            tls_version = ssl_res.get("tls_version") or ""
            if tls_version in ("TLSv1", "TLSv1.1"):
                findings.append(_finding(
                    f"Outdated TLS version negotiated: {tls_version}",
                    "The connection negotiated an obsolete TLS version. Modern clients should use TLS 1.2 or 1.3.",
                    url, "Medium", "Medium",
                    f"Negotiated protocol: {tls_version}",
                    "TLS handshake",
                    "Older TLS versions have known weaknesses.",
                    "Disable TLS 1.0/1.1 on the server; enable TLS 1.2 and 1.3.",
                    "",
                ))

    # --- DNS (detailed profile) ---------------------------------------------
    if profile == "detailed":
        dns_res = checks.check_dns(host)
        results["dns"] = dns_res
        if dns_res.get("spf") is None and any(r["type"] == "MX" for r in dns_res["records"]):
            findings.append(_finding(
                "No SPF record found for a mail-receiving domain",
                "The domain has MX records but no SPF TXT record was found, so receiving servers cannot verify which hosts may send mail for the domain. This increases spoofing risk.",
                host, "Low", "Medium",
                "MX records present; no v=spf1 TXT record in DNS answers.",
                "Public DNS TXT lookup",
                "Attackers can more easily spoof email from the domain.",
                "Publish an SPF record listing authorized sending hosts, and a DMARC policy.",
                "https://www.rfc-editor.org/rfc/rfc7208",
            ))
        if dns_res.get("dmarc") is None and any(r["type"] == "MX" for r in dns_res["records"]):
            findings.append(_finding(
                "No DMARC record found",
                "No _dmarc TXT record was found for this mail-receiving domain.",
                host, "Low", "Medium",
                "_dmarc lookup returned no v=DMARC1 record.",
                "Public DNS TXT lookup",
                "Domain owners get no reporting or enforcement against spoofed mail.",
                "Publish a DMARC record (start with p=none for monitoring, then move to quarantine/reject).",
                "https://www.rfc-editor.org/rfc/rfc7489",
            ))

    results["findings"] = findings
    results["risk_summary"] = risk_summary(findings)
    return results


def _ssl_remediation(ssl_res: dict) -> str:
    err = str(ssl_res.get("error") or "")
    if "expired" in err.lower():
        return "The certificate appears expired — renew it."
    if "self signed" in err.lower() or "self-signed" in err.lower():
        return "The certificate appears self-signed — use a publicly trusted CA."
    if "hostname" in err.lower() or "mismatch" in err.lower():
        return "The certificate name does not match — reissue with the correct hostname."
    return "Check the certificate chain and hostname configuration."
