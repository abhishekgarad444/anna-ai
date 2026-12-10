"""Authorized Testing Lab (spec section 18).

Built-in safe training material. Everything returned here is SIMULATED /
EDUCATIONAL and is always labeled as such. Lab data is never written to the
scans or findings tables and never mixed with real assessment results.
"""

LAB_NOTICE = "SIMULATED / EDUCATIONAL DATA — produced by the ANNA AI training lab. Not a real scan result."

EXAMPLES = [
    {
        "id": "lab-headers-demo",
        "type": "security_headers",
        "title": "Demonstration: a response with missing security headers",
        "simulated": True,
        "notice": LAB_NOTICE,
        "sample_target": "https://lab.example.invalid (fictional)",
        "sample_response_headers": {
            "content-type": "text/html",
            "server": "LabServer/1.0 (simulated)",
        },
        "exercise": "Run ANNA AI's Security Headers Checker mentally against these sample headers: which tracked headers are missing, and what risk does each gap create? Compare with the explanation in the AI Assistant (ask about 'headers').",
        "expected_learning": [
            "content-security-policy missing -> Medium hardening gap",
            "strict-transport-security missing -> Medium hardening gap",
            "A missing header is a hardening gap, not automatic proof of exploitation",
        ],
    },
    {
        "id": "lab-dns-demo",
        "type": "dns_records",
        "title": "Demonstration: sample DNS records for a fictional domain",
        "simulated": True,
        "notice": LAB_NOTICE,
        "sample_target": "example-lab.invalid (fictional)",
        "sample_records": [
            {"type": "A", "value": "192.0.2.10", "ttl": 3600},
            {"type": "AAAA", "value": "2001:db8::10", "ttl": 3600},
            {"type": "MX", "value": "10 mail.example-lab.invalid", "ttl": 3600},
            {"type": "TXT", "value": "v=spf1 -all", "ttl": 3600},
        ],
        "exercise": "The sample uses documentation-only IP ranges (192.0.2.0/24, 2001:db8::/32) that can never be real hosts. Identify what each record does and what is missing for email protection (DMARC).",
        "expected_learning": [
            "A/AAAA map the name to servers",
            "SPF -all means no server is authorized to send mail for the domain",
            "No _dmarc record -> add DMARC for reporting and enforcement",
        ],
    },
    {
        "id": "lab-report-demo",
        "type": "example_report",
        "title": "Demonstration: how to read an ANNA AI report",
        "simulated": True,
        "notice": LAB_NOTICE,
        "sample_finding": {
            "finding_uid": "ANNA-LAB00001",
            "title": "Missing security header: content-security-policy",
            "severity": "Medium",
            "confidence": "High",
            "evidence": "Header not present in the (simulated) response.",
            "recommended_fix": "Add a Content-Security-Policy, starting in report-only mode.",
        },
        "exercise": "Find the severity, confidence, evidence and fix in the sample finding. Why does ANNA AI never call a missing header 'critical' by default?",
        "expected_learning": [
            "Severity = how urgent; Confidence = how sure the detection is",
            "Evidence must come from an actual observation",
            "Every finding must include a defensive fix",
        ],
    },
    {
        "id": "lab-ssl-demo",
        "type": "ssl_concepts",
        "title": "Exercise: certificate validity checklist",
        "simulated": True,
        "notice": LAB_NOTICE,
        "exercise": "For any site you own, open ANNA AI's SSL/TLS Analyzer and check: (1) issuer, (2) hostname match, (3) days remaining. A valid certificate secures the connection — explain why it does not by itself make the whole website secure.",
        "expected_learning": [
            "Certificates expire — automate renewal",
            "Hostname mismatch breaks trust even with a valid CA",
            "TLS protects transport, not application logic",
        ],
    },
]


def list_examples() -> dict:
    return {"simulated": True, "notice": LAB_NOTICE, "examples": EXAMPLES}
