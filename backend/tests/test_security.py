"""URL validation, SSRF protection, private-IP blocking, redirect validation."""
import pytest

from app import security
from app.security import ValidationError


@pytest.mark.parametrize("url", [
    "ftp://example.com/file",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "example.com",
    "",
    "https://user:pass@example.com/",
])
def test_rejects_bad_urls(url):
    with pytest.raises(ValidationError):
        security.validate_url(url)


@pytest.mark.parametrize("url", [
    "http://localhost/admin",
    "http://127.0.0.1/",
    "https://127.0.0.1:8443/x",
    "http://10.0.0.5/",
    "http://172.16.0.10/",
    "http://192.168.1.1/router",
    "http://[::1]/",
    "http://169.254.169.254/latest/meta-data/",
    "https://metadata.google.internal/",
])
def test_blocks_private_and_metadata_targets(url):
    with pytest.raises(ValidationError):
        security.validate_url(url)


def test_public_ip_literal_allowed(monkeypatch):
    # 93.184.216.34 is a public IP literal; no DNS lookup needed for literals.
    assert security.validate_url("https://93.184.216.34/") == "https://93.184.216.34/"


def test_hostname_validation():
    with pytest.raises(ValidationError):
        security.validate_hostname("localhost")
    with pytest.raises(ValidationError):
        security.validate_hostname("not a host")
    with pytest.raises(ValidationError):
        security.validate_hostname("singlelabel")
    assert security.validate_hostname("Example.COM") == "example.com"


def test_is_public_ip():
    assert security.is_public_ip("8.8.8.8") is True
    assert security.is_public_ip("10.1.2.3") is False
    assert security.is_public_ip("169.254.169.254") is False
    assert security.is_public_ip("::1") is False
    assert security.is_public_ip("not-an-ip") is False


def test_dns_rebinding_guard(monkeypatch):
    """A hostname resolving to a private IP must be rejected."""
    monkeypatch.setattr(security, "resolve_host_ips", lambda h: ["192.168.0.9"])
    with pytest.raises(ValidationError):
        security.validate_url("https://evil-rebind.example.com/")


def test_redirect_to_private_blocked(monkeypatch):
    monkeypatch.setattr(security, "resolve_host_ips", lambda h: ["10.0.0.1"])
    with pytest.raises(ValidationError):
        security.validate_redirect_target("http://internal.example.com/", "https://example.com/")


def test_redirect_to_public_allowed(monkeypatch):
    monkeypatch.setattr(security, "resolve_host_ips", lambda h: ["93.184.216.34"])
    out = security.validate_redirect_target("/next", "https://example.com/start")
    assert out == "https://example.com/next"
