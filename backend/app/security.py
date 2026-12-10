"""URL validation and SSRF protection.

Every outbound request ANNA AI makes goes through this module:
- only http/https URLs
- hostname must resolve to public IP addresses only
- localhost, private, loopback, link-local (incl. cloud metadata
  169.254.169.254), multicast and reserved addresses are blocked
- redirect targets are re-validated before being followed
"""
import ipaddress
import re
import socket
from urllib.parse import urlparse

import dns.resolver

BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


class ValidationError(ValueError):
    """Raised when a target fails validation / SSRF checks."""


def is_public_ip(ip_str: str) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_host_ips(hostname: str) -> list[str]:
    """Resolve a hostname to IP strings using the system resolver + DNS."""
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(hostname, None):
            ips.add(info[4][0])
    except socket.gaierror:
        pass
    if not ips:
        for rdtype in ("A", "AAAA"):
            try:
                answers = dns.resolver.resolve(hostname, rdtype, lifetime=5)
                for rdata in answers:
                    ips.add(rdata.address)
            except Exception:
                pass
    return sorted(ips)


def validate_hostname(hostname: str) -> str:
    if not hostname:
        raise ValidationError("Hostname is empty.")
    host = hostname.strip().lower().rstrip(".")
    if host in BLOCKED_HOSTNAMES:
        raise ValidationError(f"Hostname '{host}' is blocked.")
    # Raw IP literal?
    try:
        ip = ipaddress.ip_address(host)
        if not is_public_ip(str(ip)):
            raise ValidationError(
                f"IP address {host} is private, loopback, link-local or reserved and is blocked."
            )
        return host
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(host):
        raise ValidationError(f"Hostname '{host}' is not a valid hostname.")
    if "." not in host:
        raise ValidationError("Hostname must be a fully qualified domain name.")
    return host


def assert_host_public(hostname: str) -> list[str]:
    """Resolve hostname and require ALL resolved IPs to be public.

    This is the DNS-rebinding / SSRF guard: a name that resolves to any
    private address is rejected outright.
    """
    ips = resolve_host_ips(hostname)
    if not ips:
        raise ValidationError(f"Could not resolve hostname '{hostname}'.")
    bad = [ip for ip in ips if not is_public_ip(ip)]
    if bad:
        raise ValidationError(
            f"Hostname '{hostname}' resolves to non-public address(es) {bad}; blocked for safety."
        )
    return ips


def validate_url(raw_url: str) -> str:
    """Validate a user-supplied URL for scanning. Returns the normalized URL."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValidationError("URL is required.")
    url = raw_url.strip()
    if len(url) > 2048:
        raise ValidationError("URL is too long.")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValidationError("Only http:// and https:// URLs are allowed.")
    if parsed.username or parsed.password:
        raise ValidationError("URLs with embedded credentials are not allowed.")
    host = validate_hostname(parsed.hostname or "")
    assert_host_public(host)
    return url


def validate_redirect_target(location: str, base_url: str) -> str:
    """Validate a redirect Location header before following it."""
    from urllib.parse import urljoin

    target = urljoin(base_url, location)
    return validate_url(target)
