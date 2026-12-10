"""Report generation from stored-style scan data."""
import csv
import io
import json

from app import reports

SCAN = {
    "id": 42,
    "target_url": "https://example.com",
    "scan_type": "website",
    "profile": "standard",
    "started_at": "2026-12-10T00:00:00+00:00",
    "finished_at": "2026-12-10T00:00:05+00:00",
    "status": "completed",
    "risk_summary": {"counts": {"Critical": 0, "High": 0, "Medium": 1, "Low": 0,
                                "Informational": 0},
                     "weighted_score": 12, "overall_risk": "Low"},
}
FINDINGS = [{
    "finding_uid": "ANNA-TEST0001", "title": "Missing security header: content-security-policy",
    "description": "desc", "asset": "https://example.com", "severity": "Medium",
    "confidence": "High", "evidence": "Header not present", "detection_method": "header check",
    "discovered_at": "2026-12-10T00:00:05+00:00", "business_impact": "impact",
    "recommended_fix": "Add CSP", "references": "https://developer.mozilla.org",
    "verification_status": "Open",
}]


def test_json_report():
    content, media, name = reports.generate_report(SCAN, FINDINGS, "json")
    assert media == "application/json" and name.endswith(".json")
    data = json.loads(content)
    assert data["brand"].startswith("ANNA AI")
    assert data["findings"][0]["finding_uid"] == "ANNA-TEST0001"
    assert "limitations" in data


def test_csv_report():
    content, media, name = reports.generate_report(SCAN, FINDINGS, "csv")
    rows = list(csv.reader(io.StringIO(content.decode())))
    assert rows[0][0] == "finding_uid"
    assert rows[1][1].startswith("Missing security header")


def test_pdf_report():
    content, media, name = reports.generate_report(SCAN, FINDINGS, "pdf")
    assert media == "application/pdf"
    assert content[:4] == b"%PDF"
    assert len(content) > 1000


def test_bad_format():
    import pytest
    with pytest.raises(ValueError):
        reports.generate_report(SCAN, FINDINGS, "docx")
