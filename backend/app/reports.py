"""Security report generator: PDF (reportlab), JSON, CSV (spec section 16).

Reports are generated only from stored scan data. No secrets are included.
"""
import csv
import io
import json

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas

from . import __version__
from .db import now_iso


def _report_payload(scan: dict, findings: list[dict]) -> dict:
    return {
        "brand": "ANNA AI Cybersecurity Platform",
        "tagline": "Intelligent Security. Open Knowledge. Safer Digital World.",
        "scanner_version": __version__,
        "report_generated_at": now_iso(),
        "assessment": {
            "scan_id": scan["id"],
            "target": scan["target_url"],
            "scan_type": scan["scan_type"],
            "profile": scan["profile"],
            "started_at": scan["started_at"],
            "finished_at": scan["finished_at"],
            "status": scan["status"],
        },
        "authorization_scope": (
            "Assessment performed only against the target recorded above, after "
            "explicit authorization and scope confirmation by the user."
        ),
        "overall_risk": scan.get("risk_summary", {}),
        "findings": findings,
        "limitations": (
            "This report reflects non-destructive, externally observable checks "
            "(HTTP(S), TLS, headers, public DNS) at scan time. It is not a full "
            "penetration test and does not guarantee the absence of other issues."
        ),
    }


def generate_report(scan: dict, findings: list[dict], fmt: str) -> tuple[bytes, str, str]:
    """Returns (content_bytes, media_type, filename)."""
    payload = _report_payload(scan, findings)
    scan_id = scan["id"]
    if fmt == "json":
        return (
            json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8"),
            "application/json",
            f"anna-ai-report-scan-{scan_id}.json",
        )
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "finding_uid", "title", "severity", "confidence", "asset", "evidence",
            "detection_method", "discovered_at", "business_impact",
            "recommended_fix", "references", "verification_status",
        ])
        for f in findings:
            writer.writerow([
                f.get("finding_uid", ""), f.get("title", ""), f.get("severity", ""),
                f.get("confidence", ""), f.get("asset", ""), f.get("evidence", ""),
                f.get("detection_method", ""), f.get("discovered_at", ""),
                f.get("business_impact", ""), f.get("recommended_fix", ""),
                f.get("references", ""), f.get("verification_status", ""),
            ])
        return buf.getvalue().encode("utf-8"), "text/csv", f"anna-ai-report-scan-{scan_id}.csv"
    if fmt == "pdf":
        return _pdf(payload), "application/pdf", f"anna-ai-report-scan-{scan_id}.pdf"
    raise ValueError("Unsupported report format. Use pdf, json or csv.")


def _wrap(text: str, max_chars: int = 95) -> list[str]:
    words = str(text).split()
    lines, cur = [], ""
    for w in words:
        if len(cur) + len(w) + 1 <= max_chars:
            cur = (cur + " " + w).strip()
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines or [""]


def _pdf(payload: dict) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4
    y = height - 18 * mm

    def line(text, size=10, bold=False, dy=5.2, color=(0, 0, 0)):
        nonlocal y
        if y < 18 * mm:
            c.showPage()
            y = height - 18 * mm
        c.setFillColorRGB(*color)
        c.setFont("Helvetica-Bold" if bold else "Helvetica", size)
        c.drawString(18 * mm, y, text[:130])
        y -= dy * mm

    def para(text, size=9.5):
        for ln in _wrap(text):
            line(ln, size=size, dy=4.4)

    # Header band
    c.setFillColorRGB(0.05, 0.08, 0.16)
    c.rect(0, height - 26 * mm, width, 26 * mm, stroke=0, fill=1)
    c.setFillColorRGB(1.0, 0.45, 0.05)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(18 * mm, height - 15 * mm, "ANNA AI")
    c.setFillColorRGB(1, 1, 1)
    c.setFont("Helvetica", 10)
    c.drawString(18 * mm, height - 21 * mm, "Cybersecurity Platform — Security Assessment Report")
    y = height - 34 * mm

    a = payload["assessment"]
    line("Assessment", 13, bold=True, color=(0.85, 0.35, 0.0))
    para(f"Target: {a['target']}")
    para(f"Scan ID: {a['scan_id']}  |  Type: {a['scan_type']}  |  Profile: {a['profile']}")
    para(f"Started: {a['started_at']}  |  Finished: {a['finished_at']}  |  Status: {a['status']}")
    para(f"Scanner version: {payload['scanner_version']}  |  Report generated: {payload['report_generated_at']}")
    para(f"Authorization scope: {payload['authorization_scope']}")
    y -= 2 * mm
    risk = payload["overall_risk"] or {}
    line("Overall Risk Assessment", 13, bold=True, color=(0.85, 0.35, 0.0))
    para(f"Overall risk: {risk.get('overall_risk', 'n/a')}  |  Weighted score: {risk.get('weighted_score', 'n/a')}")
    counts = risk.get("counts", {})
    para("Findings by severity: " + ", ".join(f"{k}: {v}" for k, v in counts.items()))
    y -= 2 * mm
    line("Findings", 13, bold=True, color=(0.85, 0.35, 0.0))
    if not payload["findings"]:
        para("No findings were recorded for this scan.")
    for f in payload["findings"]:
        line(f"[{f.get('severity')}] {f.get('title')}", 10.5, bold=True)
        para(f"ID: {f.get('finding_uid')}  |  Confidence: {f.get('confidence')}  |  Asset: {f.get('asset')}")
        para(f"Description: {f.get('description')}")
        para(f"Evidence: {f.get('evidence')}")
        para(f"Impact: {f.get('business_impact')}")
        para(f"Recommended fix: {f.get('recommended_fix')}")
        if f.get("references"):
            para(f"Reference: {f.get('references')}")
        y -= 1.5 * mm
    line("Limitations", 13, bold=True, color=(0.85, 0.35, 0.0))
    para(payload["limitations"])
    c.showPage()
    c.save()
    return buf.getvalue()
