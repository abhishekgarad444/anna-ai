"""Guarded optional integrations (spec sections 11–14).

Nmap, OWASP ZAP, Wireshark (pcap metadata), Metasploit (lab concepts).

Safety model for all of them:
- explicit authorization confirmation is required for anything active
- targets must be on a server-side allowlist pattern: only hostnames the
  user confirms they own/operate; private/loopback targets are only allowed
  for the explicitly-local lab connectors and are still validated
- passive/safe defaults, timeouts, output sanitization, audit logging
- if a tool is not installed, the API honestly reports that instead of
  fabricating output
"""
import re
import shutil
import struct
import subprocess

from .db import audit
from .security import ValidationError, validate_hostname

MAX_PCAP_BYTES = 25 * 1024 * 1024  # 25 MiB upload cap


def tool_status() -> dict:
    return {
        "nmap": {
            "installed": shutil.which("nmap") is not None,
            "mode": "Guarded: authorization + public/lab target validation, safe service-detection profile only, timeouts, audit log.",
        },
        "zap": {
            "installed": False,
            "daemon_configured": False,
            "mode": "Connector stub: requires a locally running OWASP ZAP daemon (not bundled). Passive scan only by default.",
            "note": "ZAP is not bundled with ANNA AI. Install OWASP ZAP separately and run its daemon locally to enable this connector.",
        },
        "wireshark": {
            "installed": True,
            "mode": "Built-in pcap/pcapng metadata analyzer (protocol distribution, packet counts, timestamps, DNS/HTTP metadata). No live capture is performed.",
        },
        "metasploit": {
            "installed": shutil.which("msfconsole") is not None,
            "mode": "Training-lab concepts only. ANNA AI never launches exploits, payloads or persistence. The connector only reports availability and explains defensive verification concepts.",
        },
    }


def _require_authorization(authorization_confirmed: bool):
    if not authorization_confirmed:
        raise ValidationError(
            "Authorization confirmation is required. Only test systems you own or are explicitly authorized to assess."
        )


def run_nmap(target: str, authorization_confirmed: bool) -> dict:
    """Run a safe nmap service-detection scan against a validated target."""
    _require_authorization(authorization_confirmed)
    host = validate_hostname(target)
    if shutil.which("nmap") is None:
        audit("integration.nmap.unavailable", host)
        return {
            "tool": "nmap",
            "target": host,
            "status": "not_installed",
            "message": "nmap is not installed on this server. Install nmap to enable this guarded integration. No scan was performed and no results were fabricated.",
        }
    # Safe profile only: service/version detection, no scripts, no OS detection
    # aggression, bounded timing, hard timeout.
    try:
        proc = subprocess.run(
            ["nmap", "-sV", "--top-ports", "20", "-T3", "--host-timeout", "60s", host],
            capture_output=True, text=True, timeout=90,
        )
    except subprocess.TimeoutExpired:
        audit("integration.nmap.timeout", host)
        return {"tool": "nmap", "target": host, "status": "timeout",
                "message": "The nmap job exceeded its time limit and was cancelled."}
    output = _sanitize(proc.stdout or "")
    audit("integration.nmap.completed", host)
    return {
        "tool": "nmap",
        "target": host,
        "status": "completed",
        "profile": "safe service detection (-sV, top 20 ports)",
        "output": output,
    }


def run_zap_passive(target_url: str, authorization_confirmed: bool) -> dict:
    """OWASP ZAP connector: honest status — passive-only, daemon required."""
    _require_authorization(authorization_confirmed)
    from .security import validate_url

    validate_url(target_url)
    audit("integration.zap.requested", target_url)
    return {
        "tool": "owasp-zap",
        "target": target_url,
        "status": "daemon_not_configured",
        "message": (
            "No OWASP ZAP daemon is configured for this ANNA AI instance, so no ZAP scan "
            "was run and no findings were generated. To enable: install OWASP ZAP, start "
            "its daemon locally, and point your own integration at it. ANNA AI uses passive "
            "scanning by default; active scanning stays disabled unless explicitly authorized."
        ),
    }


def metasploit_lab_check(authorization_confirmed: bool) -> dict:
    """Metasploit training-lab connector — concepts only, never exploitation."""
    _require_authorization(authorization_confirmed)
    installed = shutil.which("msfconsole") is not None
    audit("integration.metasploit.check", f"installed={installed}")
    return {
        "tool": "metasploit",
        "status": "lab_only",
        "msfconsole_installed": installed,
        "message": (
            "ANNA AI's Metasploit connector is for isolated training labs only. It does not "
            "launch exploits, payloads or persistence mechanisms against any target. Use it to "
            "study how a class of vulnerability works and how to verify the defensive fix "
            "(patch level, configuration, compensating controls) in your own lab."
        ),
        "defensive_verification_steps": [
            "Identify the vulnerability class in your lab asset (from your ANNA AI findings).",
            "Confirm the affected service version in the lab only.",
            "Apply the vendor patch or configuration fix.",
            "Re-scan with ANNA AI / nmap safe profile to verify the exposure is gone.",
            "Record the result in your audit log.",
        ],
    }


# ------------------------------------------------------- Wireshark (pcap)
_ETHERTYPE = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "802.1Q VLAN"}


def analyze_pcap(data: bytes) -> dict:
    """Parse a classic libpcap file with the stdlib only.

    Returns protocol distribution, packet count, capture time range and
    DNS/HTTP metadata (query names / methods+hosts) where plainly visible.
    Encrypted payload contents are never decoded or exposed.
    """
    if len(data) > MAX_PCAP_BYTES:
        raise ValidationError("Capture file exceeds the 25 MiB analysis limit.")
    if len(data) < 24:
        raise ValidationError("File is too small to be a valid pcap capture.")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    elif magic == b"\x0a\x0d\x0d\x0a":
        return {
            "format": "pcapng",
            "status": "metadata_only",
            "message": (
                "This is a pcapng file. ANNA AI's built-in analyzer reports file-level "
                "metadata for pcapng; export as classic pcap in Wireshark "
                "(File > Export Specified Packets) for full protocol distribution."
            ),
            "file_size_bytes": len(data),
        }
    else:
        raise ValidationError("Unsupported file: not a pcap/pcapng capture (bad magic number).")

    _magic, major, minor, _tz, _sig, _snaplen, network = struct.unpack(endian + "IHHiiII", data[:24])
    offset = 24
    count = 0
    protocols: dict[str, int] = {}
    ip_protocols: dict[str, int] = {}
    first_ts = None
    last_ts = None
    dns_queries: list[str] = []
    http_requests: list[str] = []
    ip_proto_names = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}
    while offset + 16 <= len(data):
        ts_sec, ts_usec, incl_len, _orig = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if incl_len > len(data) - offset:
            break
        pkt = data[offset:offset + incl_len]
        offset += incl_len
        count += 1
        ts = ts_sec + ts_usec / 1e6
        first_ts = ts if first_ts is None else min(first_ts, ts)
        last_ts = ts if last_ts is None else max(last_ts, ts)
        if network == 1 and len(pkt) >= 14:  # Ethernet
            etype = struct.unpack(">H", pkt[12:14])[0]
            name = _ETHERTYPE.get(etype, f"Ethertype 0x{etype:04x}")
            protocols[name] = protocols.get(name, 0) + 1
            payload = pkt[14:]
            if etype == 0x0800 and len(payload) >= 20:
                proto = payload[9]
                ip_protocols[ip_proto_names.get(proto, f"IP proto {proto}")] = \
                    ip_protocols.get(ip_proto_names.get(proto, f"IP proto {proto}"), 0) + 1
                ihl = (payload[0] & 0x0F) * 4
                l4 = payload[ihl:]
                _inspect_l4(l4, proto, dns_queries, http_requests)
            elif etype == 0x86DD and len(payload) >= 40:
                proto = payload[6]
                ip_protocols[ip_proto_names.get(proto, f"IP proto {proto}")] = \
                    ip_protocols.get(ip_proto_names.get(proto, f"IP proto {proto}"), 0) + 1
                _inspect_l4(payload[40:], proto, dns_queries, http_requests)
    audit("integration.wireshark.analyze", f"packets={count}")
    return {
        "format": "pcap",
        "pcap_version": f"{major}.{minor}",
        "file_size_bytes": len(data),
        "packet_count": count,
        "first_packet_timestamp": first_ts,
        "last_packet_timestamp": last_ts,
        "protocol_distribution": protocols,
        "ip_protocol_distribution": ip_protocols,
        "dns_queries": dns_queries[:100],
        "http_requests": http_requests[:100],
        "note": "Only metadata is shown. ANNA AI does not extract credentials or private message contents from captures.",
    }


def _inspect_l4(l4: bytes, proto: int, dns_queries: list, http_requests: list):
    try:
        if proto == 17 and len(l4) >= 8:  # UDP
            sport, dport = struct.unpack(">HH", l4[:4])
            payload = l4[8:]
            if (sport == 53 or dport == 53) and len(payload) > 12:
                name = _dns_qname(payload)
                if name:
                    dns_queries.append(name)
        elif proto == 6 and len(l4) >= 20:  # TCP
            sport, dport = struct.unpack(">HH", l4[:4])
            doff = (l4[12] >> 4) * 4
            payload = l4[doff:]
            if sport == 53 or dport == 53:
                pass  # DNS over TCP skipped for simplicity
            elif payload[:4] in (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE") or payload[:7] == b"OPTIONS":
                first_line = payload.split(b"\r\n", 1)[0][:200]
                http_requests.append(_sanitize(first_line.decode("latin-1", "replace")))
    except Exception:
        pass


def _dns_qname(payload: bytes) -> str | None:
    try:
        off = 12
        labels = []
        while off < len(payload) and payload[off] != 0:
            ln = payload[off]
            if ln > 63:
                return None
            labels.append(payload[off + 1:off + 1 + ln].decode("latin-1", "replace"))
            off += 1 + ln
        return ".".join(labels) or None
    except Exception:
        return None


def _sanitize(text: str) -> str:
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", text)
    return text[:8000]
