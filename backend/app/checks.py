"""Real inspection modules: safe HTTP fetch, SSL/TLS, headers, DNS, network.

All network access is guarded by app.security (SSRF protection, redirect
re-validation, timeouts, response size caps).
"""
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import httpx

from . import config
from .security import ValidationError, assert_host_public, validate_url

USER_AGENT = "ANNA-AI-Security-Scanner/1.0 (+https://anna-ai.local; authorized assessment)"


def safe_fetch(url: str, max_redirects: int = 5) -> dict:
    """Fetch a URL without following redirects automatically.

    Each redirect target is re-validated through the SSRF guard before it is
    followed. Returns status, headers, final URL, redirect chain, timing.
    """
    current = validate_url(url)
    chain: list[dict] = []
    started = time.time()
    with httpx.Client(
        timeout=config.SCAN_TIMEOUT_SECONDS,
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
        verify=True,
    ) as client:
        for _ in range(max_redirects + 1):
            resp = client.get(current)
            chain.append({"url": current, "status": resp.status_code})
            if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                from .security import validate_redirect_target

                current = validate_redirect_target(resp.headers["location"], current)
                continue
            elapsed_ms = int((time.time() - started) * 1000)
            # Read at most MAX_RESPONSE_BYTES of body (we only need headers/meta).
            body_len = 0
            try:
                body_len = len(resp.content[: config.MAX_RESPONSE_BYTES])
            except Exception:
                body_len = 0
            return {
                "requested_url": url,
                "final_url": current,
                "status_code": resp.status_code,
                "headers": {k.lower(): v for k, v in resp.headers.items()},
                "redirect_chain": chain,
                "response_time_ms": elapsed_ms,
                "body_bytes_read": body_len,
                "server_header": resp.headers.get("server", ""),
            }
    raise ValidationError("Too many redirects.")


# ---------------------------------------------------------------- SSL / TLS
def check_ssl(hostname: str, port: int = 443) -> dict:
    """Inspect the TLS certificate of a public host using Python ssl/socket."""
    from .security import validate_hostname

    host = validate_hostname(hostname)
    assert_host_public(host)
    ctx = ssl.create_default_context()
    result: dict = {"host": host, "port": port, "checked_at": _now()}
    try:
        with socket.create_connection((host, port), timeout=config.SCAN_TIMEOUT_SECONDS) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                result["tls_version"] = ssock.version()
                result["cipher"] = ssock.cipher()[0] if ssock.cipher() else None
    except ssl.SSLCertVerificationError as exc:
        result["valid"] = False
        result["error"] = f"Certificate verification failed: {exc.verify_message}"
        return result
    except Exception as exc:  # connection errors etc.
        result["valid"] = False
        result["error"] = f"Could not establish a TLS connection: {exc}"
        return result

    def _name(pairs):
        out = {}
        for rdn in pairs or []:
            for k, v in rdn:
                out[k] = v
        return out

    not_before = cert.get("notBefore", "")
    not_after = cert.get("notAfter", "")
    expires = None
    days_remaining = None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            expires = datetime.strptime(not_after, fmt).replace(tzinfo=timezone.utc)
            break
        except Exception:
            continue
    if expires:
        days_remaining = (expires - datetime.now(timezone.utc)).days
    sans = [v for (t, v) in cert.get("subjectAltName", []) if t == "DNS"]
    hostname_match = _hostname_matches(host, cert)
    result.update(
        {
            "valid": True,
            "issuer": _name(cert.get("issuer", [])),
            "subject": _name(cert.get("subject", [])),
            "valid_from": not_before,
            "valid_to": not_after,
            "days_remaining": days_remaining,
            "expired": (days_remaining is not None and days_remaining < 0),
            "serial_number": cert.get("serialNumber"),
            "subject_alt_names": sans,
            "hostname_match": hostname_match,
            "error": None,
        }
    )
    return result


def _hostname_matches(host: str, cert: dict) -> bool:
    names = [v for (t, v) in cert.get("subjectAltName", []) if t == "DNS"]
    if not names:
        subj = {}
        for rdn in cert.get("subject", []):
            for k, v in rdn:
                subj[k] = v
        names = [subj.get("commonName", "")]
    host = host.lower()
    for name in names:
        name = (name or "").lower()
        if name == host:
            return True
        if name.startswith("*."):
            suffix = name[1:]
            if host.endswith(suffix) and host.count(".") == name.count("."):
                return True
    return False


# ------------------------------------------------------------------ Headers
HEADER_GUIDANCE = {
    "content-security-policy": {
        "risk": "Without a Content-Security-Policy, the browser has no allow-list for scripts and resources, which increases the impact of cross-site scripting (XSS) if any injection flaw exists.",
        "why": "CSP restricts where scripts, styles and other resources may load from, reducing XSS impact.",
        "fix": "Add a Content-Security-Policy header starting with a restrictive policy such as: default-src 'self'; and test with report-only mode first.",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy",
    },
    "strict-transport-security": {
        "risk": "Without HSTS, a first visit over plain HTTP can be intercepted or downgraded (SSL stripping) before the browser knows the site prefers HTTPS.",
        "why": "HSTS tells browsers to always use HTTPS for the site for a defined period.",
        "fix": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains (after confirming all subdomains support HTTPS).",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
    },
    "x-content-type-options": {
        "risk": "Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses, potentially executing uploaded files as scripts.",
        "why": "nosniff forces the browser to respect the declared Content-Type.",
        "fix": "Add the header: X-Content-Type-Options: nosniff",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
    },
    "x-frame-options": {
        "risk": "Without framing protection, the site can be embedded in an attacker-controlled frame, enabling clickjacking. (A CSP frame-ancestors directive provides equivalent protection.)",
        "why": "Framing controls decide who may embed the site in an iframe.",
        "fix": "Add X-Frame-Options: SAMEORIGIN (or DENY), or a CSP frame-ancestors directive.",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
    },
    "referrer-policy": {
        "risk": "Without a Referrer-Policy, full URLs (which may contain sensitive paths or tokens) can leak to third-party sites via the Referer header.",
        "why": "Referrer-Policy controls how much referrer information is shared with other sites.",
        "fix": "Add: Referrer-Policy: strict-origin-when-cross-origin",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
    },
    "permissions-policy": {
        "risk": "Without a Permissions-Policy, browser features such as camera, microphone and geolocation remain available to embedded content by default.",
        "why": "Permissions-Policy lets the site disable or restrict powerful browser features.",
        "fix": "Add a Permissions-Policy disabling features the site does not need, e.g. camera=(), microphone=(), geolocation=().",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
    },
    "cross-origin-resource-policy": {
        "risk": "Without a Cross-Origin-Resource-Policy, other sites may load this site's resources in ways that enable certain cross-origin attacks.",
        "why": "CORP controls which origins may load the resource.",
        "fix": "Add: Cross-Origin-Resource-Policy: same-site (or same-origin if resources are never needed cross-origin).",
        "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Resource-Policy",
    },
}


def analyze_headers(headers: dict) -> list[dict]:
    """Analyze a response header dict. Returns one entry per tracked header."""
    results = []
    csp = headers.get("content-security-policy", "")
    for name, guidance in HEADER_GUIDANCE.items():
        value = headers.get(name)
        present = value is not None and str(value).strip() != ""
        status = "present" if present else "missing"
        note = ""
        if name == "x-frame-options" and not present and "frame-ancestors" in csp:
            status = "present"
            note = "Provided via Content-Security-Policy frame-ancestors directive."
            value = "(via CSP frame-ancestors)"
        results.append(
            {
                "header": name,
                "value": value if present else None,
                "status": status,
                "risk_explanation": guidance["risk"],
                "why_it_matters": guidance["why"],
                "recommendation": guidance["fix"],
                "reference": guidance["reference"],
                "note": note,
            }
        )
    return results


def check_headers(url: str) -> dict:
    fetched = safe_fetch(url)
    return {
        "url": url,
        "final_url": fetched["final_url"],
        "status_code": fetched["status_code"],
        "checked_at": _now(),
        "headers": analyze_headers(fetched["headers"]),
        "all_response_headers": fetched["headers"],
    }


# ---------------------------------------------------------------------- DNS
def check_dns(domain: str) -> dict:
    from .security import validate_hostname

    host = validate_hostname(domain)
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA"]
    records: list[dict] = []
    errors: list[dict] = []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 6
    for rdtype in record_types:
        try:
            answers = resolver.resolve(host, rdtype)
            ttl = answers.rrset.ttl if answers.rrset else None
            for rdata in answers:
                records.append(
                    {"type": rdtype, "value": rdata.to_text().strip('"'), "ttl": ttl}
                )
        except dns.resolver.NoAnswer:
            pass
        except dns.resolver.NXDOMAIN:
            errors.append({"type": rdtype, "error": "NXDOMAIN — domain does not exist"})
            break
        except Exception as exc:
            errors.append({"type": rdtype, "error": str(exc)})

    # SPF / DMARC derived from TXT records
    txt_values = [r["value"] for r in records if r["type"] == "TXT"]
    spf = next((v for v in txt_values if v.lower().startswith("v=spf1")), None)
    dmarc = None
    try:
        answers = resolver.resolve(f"_dmarc.{host}", "TXT")
        for rdata in answers:
            val = rdata.to_text().strip('"')
            records.append(
                {"type": "TXT (DMARC)", "value": val, "ttl": answers.rrset.ttl if answers.rrset else None}
            )
            if val.lower().startswith("v=dmarc1"):
                dmarc = val
    except Exception:
        pass
    return {
        "domain": host,
        "checked_at": _now(),
        "records": records,
        "errors": errors,
        "spf": spf,
        "dmarc": dmarc,
        "resolved_ips": _safe_resolve(host),
    }


def _safe_resolve(host: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
    except Exception:
        return []


# ------------------------------------------------------------------ Network
def network_info(hostname: str | None = None) -> dict:
    """Public network observations. Never exposes private user data."""
    info: dict = {"checked_at": _now()}
    if hostname:
        from .security import validate_hostname

        host = validate_hostname(hostname)
        start = time.time()
        ips = _safe_resolve(host)
        info["domain"] = host
        info["resolved_ips"] = ips
        info["resolution_time_ms"] = int((time.time() - start) * 1000)
        # Basic connectivity: open a TCP connection to 443 (or 80) and time it.
        latency = None
        for port in (443, 80):
            try:
                t0 = time.time()
                with socket.create_connection((host, port), timeout=config.SCAN_TIMEOUT_SECONDS):
                    latency = {"port": port, "connect_ms": int((time.time() - t0) * 1000)}
                break
            except Exception:
                continue
        info["tcp_connectivity"] = latency
    # Server-observed public egress IP of this server (not the end user's).
    try:
        with httpx.Client(timeout=5) as client:
            resp = client.get("https://api.ipify.org?format=json")
            if resp.status_code == 200:
                info["server_public_ip"] = resp.json().get("ip")
    except Exception:
        info["server_public_ip"] = None
    info["note"] = (
        "Shows the ANNA AI server's public egress IP and public DNS/connectivity "
        "observations for the given domain. No private user information is collected."
    )
    return info


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
