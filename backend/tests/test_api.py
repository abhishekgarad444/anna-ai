"""API tests using FastAPI TestClient with mocked network checks.

No test touches a third-party website: scanner/check functions are replaced
with local fakes, and SSRF validation runs for real.
"""
import pytest

from app import main as main_module
from app import scanner


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_dashboard_empty_is_honest(client):
    r = client.get("/api/dashboard")
    assert r.status_code == 200
    d = r.json()
    assert d["total_scans"] == 0
    assert d["total_findings"] == 0


def test_scan_requires_confirmations(client):
    r = client.post("/api/scans", json={
        "url": "https://example.com", "profile": "quick",
        "authorization_confirmed": False, "scope_confirmed": False,
    })
    assert r.status_code == 400
    assert "Authorization" in r.json()["error"]


def test_scan_blocks_private_target(client):
    r = client.post("/api/scans", json={
        "url": "http://192.168.1.10/admin", "profile": "quick",
        "authorization_confirmed": True, "scope_confirmed": True,
    })
    assert r.status_code == 400


def test_scan_blocks_metadata_target(client):
    r = client.post("/api/scans", json={
        "url": "http://169.254.169.254/latest/meta-data/", "profile": "quick",
        "authorization_confirmed": True, "scope_confirmed": True,
    })
    assert r.status_code == 400


def _fake_scan(url, profile="standard"):
    return {
        "target_url": url, "host": "example.com", "profile": profile,
        "http": {"status_code": 200},
        "findings": [{
            "finding_uid": "ANNA-FAKE0001", "title": "Missing security header: referrer-policy",
            "description": "d", "asset": url, "severity": "Low", "confidence": "High",
            "evidence": "Header not present", "detection_method": "header check",
            "discovered_at": "2026-12-10T00:00:00+00:00", "business_impact": "i",
            "recommended_fix": "Add the header", "references": "", "verification_status": "Open",
        }],
        "risk_summary": {"counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 1,
                                    "Informational": 0},
                         "weighted_score": 5, "overall_risk": "Low"},
    }


def test_full_scan_flow_with_mocked_checks(client, monkeypatch):
    from app import security
    # Simulate public DNS (the sandbox resolver returns fake-IP range addresses).
    monkeypatch.setattr(security, "resolve_host_ips", lambda h: ["93.184.216.34"])
    monkeypatch.setattr(scanner, "run_website_scan", _fake_scan)
    r = client.post("/api/scans", json={
        "url": "https://example.com", "profile": "standard",
        "authorization_confirmed": True, "scope_confirmed": True,
    })
    assert r.status_code == 200, r.text
    scan = r.json()
    assert scan["status"] == "completed"
    assert scan["findings_count"] == 1
    assert scan["findings"][0]["severity"] == "Low"
    scan_id = scan["id"]

    # History + dashboard reflect the stored scan.
    hist = client.get("/api/history").json()
    assert any(s["id"] == scan_id for s in hist["scans"])
    dash = client.get("/api/dashboard").json()
    assert dash["total_scans"] >= 1 and dash["low"] >= 1

    # Reports in all three formats.
    for fmt, marker in (("json", b"ANNA-FAKE0001"), ("csv", b"finding_uid"), ("pdf", b"%PDF")):
        rep = client.post(f"/api/reports/{scan_id}?format={fmt}")
        assert rep.status_code == 200
        assert marker in rep.content

    # Delete works.
    assert client.delete(f"/api/scans/{scan_id}").status_code == 200
    assert client.get(f"/api/scans/{scan_id}").status_code == 404


def test_assistant_endpoint(client):
    r = client.post("/api/assistant", json={"question": "What is HSTS / strict-transport-security?", "lang": "en"})
    assert r.status_code == 200
    assert "HTTPS" in r.json()["answer"]


def test_lab_endpoint_labeled(client):
    r = client.get("/api/lab/examples")
    assert r.status_code == 200
    assert r.json()["simulated"] is True


def test_monitoring_requires_authorization(client):
    r = client.post("/api/monitoring", json={
        "asset_url": "https://example.com", "checks": ["availability"],
        "authorization_confirmed": False,
    })
    assert r.status_code == 400


def test_monitoring_flow_with_mocked_checks(client, monkeypatch):
    from app import checks, monitoring, security

    monkeypatch.setattr(security, "resolve_host_ips", lambda h: ["93.184.216.34"])
    monkeypatch.setattr(checks, "safe_fetch", lambda url: {
        "status_code": 200, "final_url": url, "response_time_ms": 42,
        "headers": {}, "redirect_chain": [], "server_header": "",
    })
    r = client.post("/api/monitoring", json={
        "asset_url": "https://example.com", "checks": ["availability"],
        "authorization_confirmed": True,
    })
    assert r.status_code == 200, r.text
    job_id = r.json()["id"]
    run = client.post(f"/api/monitoring/{job_id}/run")
    assert run.status_code == 200
    assert run.json()["http_status"] == 200
    hist = client.get(f"/api/monitoring/{job_id}/history").json()
    assert len(hist["results"]) == 1
    paused = client.post(f"/api/monitoring/{job_id}/pause")
    assert paused.json()["status"] == "paused"


def test_integrations_status(client):
    r = client.get("/api/integrations/status")
    assert r.status_code == 200
    assert "wireshark" in r.json()


def test_frontend_served(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "ANNA AI" in r.text
