"""Assistant, lab labeling, integrations guards, pcap parsing."""
import struct

import pytest

from app import assistant, integrations, lab
from app.security import ValidationError


def test_assistant_offline_english():
    r = assistant.ask("What is a Content-Security-Policy?", "en")
    assert r["source"] == "offline_knowledge_base"
    assert "default-src" in r["answer"]


def test_assistant_offline_hindi():
    r = assistant.ask("content-security-policy kya hai?", "hi")
    assert "CSP" in r["answer"]


def test_assistant_fallback_lists_topics():
    r = assistant.ask("hello there", "en")
    assert "content-security-policy" in r["answer"]


def test_lab_is_labeled_simulated():
    data = lab.list_examples()
    assert data["simulated"] is True
    assert "SIMULATED" in data["notice"]
    assert len(data["examples"]) >= 4
    for ex in data["examples"]:
        assert ex["simulated"] is True


def test_nmap_requires_authorization():
    with pytest.raises(ValidationError):
        integrations.run_nmap("example.com", False)


def test_zap_requires_authorization():
    with pytest.raises(ValidationError):
        integrations.run_zap_passive("https://example.com", False)


def test_zap_honest_when_unconfigured(monkeypatch):
    from app import security
    monkeypatch.setattr(security, "resolve_host_ips", lambda h: ["93.184.216.34"])
    r = integrations.run_zap_passive("https://example.com", True)
    assert r["status"] == "daemon_not_configured"
    assert "no findings were generated" in r["message"].lower()


def test_metasploit_is_lab_only():
    r = integrations.metasploit_lab_check(True)
    assert r["status"] == "lab_only"
    assert "does not" in r["message"]


def test_tool_status_shape():
    st = integrations.tool_status()
    for tool in ("nmap", "zap", "wireshark", "metasploit"):
        assert tool in st and "installed" in st[tool]


def _build_pcap() -> bytes:
    # One Ethernet/IPv4/UDP DNS packet for example.com + one TCP HTTP GET.
    def dns_packet():
        eth = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack(">H", 0x0800)
        qname = b"\x07example\x03com\x00"
        dns = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
        udp = struct.pack(">HHHH", 12345, 53, 8 + len(dns), 0) + dns
        total = 20 + len(udp)
        ip = struct.pack(">BBHHHBBH", 0x45, 0, total, 1, 0, 64, 17, 0) + b"\x01\x02\x03\x04" + b"\x08\x08\x08\x08"
        return eth + ip + udp

    def http_packet():
        eth = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack(">H", 0x0800)
        payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
        tcp = struct.pack(">HHIIHHHH", 40000, 80, 1, 1, 0x5018, 8192, 0, 0) + payload
        total = 20 + len(tcp)
        ip = struct.pack(">BBHHHBBH", 0x45, 0, total, 2, 0, 64, 6, 0) + b"\x01\x02\x03\x04" + b"\x05\x06\x07\x08"
        return eth + ip + tcp

    out = struct.pack("<IHHiiII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, pkt in enumerate([dns_packet(), http_packet()]):
        out += struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt)) + pkt
    return out


def test_pcap_analysis():
    r = integrations.analyze_pcap(_build_pcap())
    assert r["format"] == "pcap"
    assert r["packet_count"] == 2
    assert r["protocol_distribution"].get("IPv4") == 2
    assert "example.com" in r["dns_queries"]
    assert any("GET /index.html" in h for h in r["http_requests"])


def test_pcap_rejects_garbage():
    with pytest.raises(ValidationError):
        integrations.analyze_pcap(b"this is not a capture file at all........")
