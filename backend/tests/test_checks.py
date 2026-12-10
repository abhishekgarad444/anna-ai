"""Header analysis, risk calculation, SSL hostname matching."""
from app import checks, scanner


def test_headers_all_missing():
    results = checks.analyze_headers({})
    assert len(results) == 7
    assert all(r["status"] == "missing" for r in results)
    for r in results:
        assert r["recommendation"]
        assert r["reference"].startswith("https://")
        assert r["risk_explanation"]


def test_headers_present():
    headers = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "x-frame-options": "SAMEORIGIN",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=()",
        "cross-origin-resource-policy": "same-site",
    }
    results = checks.analyze_headers(headers)
    assert all(r["status"] == "present" for r in results)


def test_frame_ancestors_counts_as_framing_protection():
    results = checks.analyze_headers({"content-security-policy": "frame-ancestors 'self'"})
    xfo = next(r for r in results if r["header"] == "x-frame-options")
    assert xfo["status"] == "present"


def test_risk_summary_empty():
    s = scanner.risk_summary([])
    assert s["overall_risk"] == "Minimal"
    assert s["weighted_score"] == 0


def test_risk_summary_levels():
    f = [{"severity": "Critical"}]
    assert scanner.risk_summary(f)["overall_risk"] == "High"
    f = [{"severity": "Low"}, {"severity": "Informational"}]
    assert scanner.risk_summary(f)["overall_risk"] == "Low"
    f = [{"severity": "Medium"}, {"severity": "Medium"}, {"severity": "Low"}]
    assert scanner.risk_summary(f)["overall_risk"] == "Medium"


def test_hostname_matching():
    cert = {"subjectAltName": [("DNS", "example.com"), ("DNS", "*.example.org")],
            "subject": []}
    assert checks._hostname_matches("example.com", cert) is True
    assert checks._hostname_matches("www.example.org", cert) is True
    assert checks._hostname_matches("deep.www.example.org", cert) is False
    assert checks._hostname_matches("other.com", cert) is False
