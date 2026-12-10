"""ANNA AI Cybersecurity Platform — FastAPI application (spec section 21).

REST API + serves the frontend SPA. Structured errors (no stack traces),
simple per-IP rate limiting, audit logging, health endpoint.
"""
import json
import time
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, File, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, assistant, checks, config, integrations, lab, monitoring, reports, scanner
from .db import audit, get_conn, init_db, now_iso, row_to_dict
from .security import ValidationError, validate_hostname, validate_url

app = FastAPI(
    title="ANNA AI Cybersecurity Platform",
    version=__version__,
    description="Intelligent Security. Open Knowledge. Safer Digital World.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8000", "http://127.0.0.1:8000"],
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)

# ------------------------------------------------------------- rate limiting
_hits: dict[str, deque] = defaultdict(deque)


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        ip = request.client.host if request.client else "unknown"
        now = time.time()
        window = _hits[ip]
        while window and window[0] < now - 60:
            window.popleft()
        if len(window) >= config.RATE_LIMIT_PER_MINUTE:
            return JSONResponse(
                status_code=429,
                content={"error": "Rate limit exceeded. Please wait a minute and try again."},
            )
        window.append(now)
    return await call_next(request)


@app.exception_handler(ValidationError)
async def validation_handler(_request: Request, exc: ValidationError):
    return JSONResponse(status_code=400, content={"error": str(exc)})


@app.exception_handler(KeyError)
async def not_found_handler(_request: Request, exc: KeyError):
    return JSONResponse(status_code=404, content={"error": str(exc)})


@app.on_event("startup")
def _startup():
    init_db()
    audit("app.startup", f"version={__version__}")


# ------------------------------------------------------------------- models
class ScanRequest(BaseModel):
    url: str
    name: str = ""
    profile: str = Field(default="standard", pattern="^(quick|standard|detailed)$")
    authorization_confirmed: bool = False
    scope_confirmed: bool = False


class HostRequest(BaseModel):
    host: str


class UrlRequest(BaseModel):
    url: str


class AssistantRequest(BaseModel):
    question: str
    lang: str = "en"
    context: str = ""


class MonitoringRequest(BaseModel):
    asset_url: str
    checks: list[str] = ["availability", "certificate"]
    authorization_confirmed: bool = False


class IntegrationTargetRequest(BaseModel):
    target: str
    authorization_confirmed: bool = False


# -------------------------------------------------------------------- misc
@app.get("/health")
def health():
    return {"status": "ok", "service": "ANNA AI", "version": __version__, "time": now_iso()}


@app.get("/api/dashboard")
def dashboard():
    with get_conn() as conn:
        total_scans = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
        websites = conn.execute("SELECT COUNT(DISTINCT target_url) c FROM scans").fetchone()["c"]
        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) c FROM findings GROUP BY severity"
        ).fetchall()
        latest = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        recent = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 5").fetchall()
        report_count = conn.execute("SELECT COUNT(*) c FROM reports").fetchone()["c"]
    counts = {r["severity"]: r["c"] for r in sev_rows}
    total_findings = sum(counts.values())
    return {
        "total_scans": total_scans,
        "websites_assessed": websites,
        "total_findings": total_findings,
        "critical": counts.get("Critical", 0),
        "high": counts.get("High", 0),
        "medium": counts.get("Medium", 0),
        "low": counts.get("Low", 0),
        "informational": counts.get("Informational", 0),
        "latest_scan": row_to_dict(latest),
        "recent_scans": [row_to_dict(r) for r in recent],
        "total_reports": report_count,
        "note": "All statistics are computed from scans actually stored in this ANNA AI database. Nothing is simulated here.",
    }


# ------------------------------------------------------------------- scans
@app.post("/api/scans")
def create_scan(req: ScanRequest):
    if not req.authorization_confirmed:
        raise ValidationError(
            "Authorization confirmation is required: only scan websites you own or are explicitly authorized to assess."
        )
    if not req.scope_confirmed:
        raise ValidationError(
            "Scope confirmation is required: confirm the target is within your authorized scope."
        )
    url = validate_url(req.url)
    host = urlparse(url).hostname
    started = now_iso()
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO assets (url, hostname, name, created_at) VALUES (?, ?, ?, ?)",
            (url, host, req.name, started),
        )
        asset_id = cur.lastrowid
        conn.execute(
            "INSERT INTO authorization_records (asset_id, target, authorization_confirmed, scope_confirmed, confirmed_at) VALUES (?, ?, 1, 1, ?)",
            (asset_id, url, started),
        )
        cur = conn.execute(
            "INSERT INTO scans (asset_id, target_url, scan_type, profile, status, started_at) VALUES (?, ?, 'website', ?, 'running', ?)",
            (asset_id, url, req.profile, started),
        )
        scan_id = cur.lastrowid
    audit("scan.started", f"scan_id={scan_id} target={url} profile={req.profile}")
    try:
        result = scanner.run_website_scan(url, req.profile)
        findings = result.pop("findings")
        risk = result.pop("risk_summary")
        finished = now_iso()
        with get_conn() as conn:
            conn.execute(
                "UPDATE scans SET status='completed', finished_at=?, findings_count=?, risk_summary=?, raw_results=? WHERE id=?",
                (finished, len(findings), json.dumps(risk), json.dumps(result), scan_id),
            )
            for f in findings:
                conn.execute(
                    """INSERT INTO findings (scan_id, finding_uid, title, description, asset, severity,
                       confidence, evidence, detection_method, discovered_at, business_impact,
                       recommended_fix, "references", verification_status)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        scan_id, f["finding_uid"], f["title"], f["description"], f["asset"],
                        f["severity"], f["confidence"], f["evidence"], f["detection_method"],
                        f["discovered_at"], f["business_impact"], f["recommended_fix"],
                        f["references"], f["verification_status"],
                    ),
                )
        audit("scan.completed", f"scan_id={scan_id} findings={len(findings)}")
    except Exception as exc:
        with get_conn() as conn:
            conn.execute(
                "UPDATE scans SET status='failed', finished_at=?, error=? WHERE id=?",
                (now_iso(), str(exc)[:500], scan_id),
            )
        audit("scan.failed", f"scan_id={scan_id} error={exc}")
        raise ValidationError(f"Scan failed: {exc}")
    return get_scan(scan_id)


@app.get("/api/scans")
def list_scans():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 200").fetchall()
    return {"scans": [row_to_dict(r) for r in rows]}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int):
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            raise KeyError("Scan not found")
        scan = row_to_dict(row)
        frows = conn.execute("SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()
    scan["findings"] = [row_to_dict(r) for r in frows]
    return scan


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int):
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        if cur.rowcount == 0:
            raise KeyError("Scan not found")
    audit("scan.deleted", f"scan_id={scan_id}")
    return {"deleted": scan_id}


@app.get("/api/history")
def history(q: str = "", severity: str = ""):
    query = "SELECT * FROM scans WHERE 1=1"
    params: list = []
    if q:
        query += " AND target_url LIKE ?"
        params.append(f"%{q}%")
    query += " ORDER BY id DESC LIMIT 200"
    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
        scans = [row_to_dict(r) for r in rows]
        if severity:
            ids = [s["id"] for s in scans]
            if ids:
                marks = ",".join("?" * len(ids))
                frows = conn.execute(
                    f"SELECT DISTINCT scan_id FROM findings WHERE severity = ? AND scan_id IN ({marks})",
                    [severity] + ids,
                ).fetchall()
                keep = {r["scan_id"] for r in frows}
                scans = [s for s in scans if s["id"] in keep]
    return {"scans": scans}


# ------------------------------------------------------------- single checks
@app.post("/api/ssl")
def ssl_check(req: HostRequest):
    host = req.host.strip()
    if "://" in host:
        host = urlparse(host).hostname or host
    result = checks.check_ssl(host)
    audit("check.ssl", host)
    return result


@app.post("/api/headers")
def headers_check(req: UrlRequest):
    result = checks.check_headers(req.url)
    audit("check.headers", req.url)
    return result


@app.post("/api/dns")
def dns_check(req: HostRequest):
    domain = req.host.strip()
    if "://" in domain:
        domain = urlparse(domain).hostname or domain
    result = checks.check_dns(domain)
    audit("check.dns", domain)
    return result


@app.get("/api/network/ip")
def network_ip(domain: str = ""):
    return checks.network_info(domain or None)


# ------------------------------------------------------------------ reports
@app.post("/api/reports/{scan_id}")
def make_report(scan_id: int, format: str = "pdf"):
    scan = get_scan(scan_id)
    findings = scan.pop("findings")
    content, media_type, filename = reports.generate_report(scan, findings, format.lower())
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO reports (scan_id, format, generated_at, file_path) VALUES (?, ?, ?, ?)",
            (scan_id, format.lower(), now_iso(), filename),
        )
    audit("report.generated", f"scan_id={scan_id} format={format}")
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------- assistant
@app.post("/api/assistant")
def ask_assistant(req: AssistantRequest):
    if not req.question.strip():
        raise ValidationError("Question is required.")
    return assistant.ask(req.question, req.lang, req.context)


# ---------------------------------------------------------------------- lab
@app.get("/api/lab/examples")
def lab_examples():
    return lab.list_examples()


# ---------------------------------------------------------------- monitoring
@app.post("/api/monitoring")
def create_monitoring(req: MonitoringRequest):
    job = monitoring.create_job(req.asset_url, req.checks, req.authorization_confirmed)
    audit("monitoring.created", f"job={job['id']} asset={req.asset_url}")
    return job


@app.get("/api/monitoring")
def list_monitoring():
    return {"jobs": monitoring.list_jobs()}


@app.post("/api/monitoring/{job_id}/run")
def run_monitoring(job_id: int):
    try:
        return monitoring.run_job(job_id)
    except KeyError:
        raise KeyError("Monitoring job not found")


@app.post("/api/monitoring/{job_id}/pause")
def pause_monitoring(job_id: int):
    job = monitoring.set_status(job_id, "paused")
    if job is None:
        raise KeyError("Monitoring job not found")
    return job


@app.post("/api/monitoring/{job_id}/resume")
def resume_monitoring(job_id: int):
    job = monitoring.set_status(job_id, "active")
    if job is None:
        raise KeyError("Monitoring job not found")
    return job


@app.get("/api/monitoring/{job_id}/history")
def monitoring_history(job_id: int):
    return {"results": monitoring.job_history(job_id)}


# --------------------------------------------------------------- integrations
@app.get("/api/integrations/status")
def integrations_status():
    return integrations.tool_status()


@app.post("/api/integrations/nmap")
def integration_nmap(req: IntegrationTargetRequest):
    return integrations.run_nmap(req.target, req.authorization_confirmed)


@app.post("/api/integrations/zap")
def integration_zap(req: IntegrationTargetRequest):
    return integrations.run_zap_passive(req.target, req.authorization_confirmed)


@app.post("/api/integrations/metasploit/check")
def integration_msf(req: IntegrationTargetRequest):
    return integrations.metasploit_lab_check(req.authorization_confirmed)


@app.post("/api/integrations/wireshark/analyze")
async def integration_wireshark(file: UploadFile = File(...)):
    data = await file.read()
    if len(data) > integrations.MAX_PCAP_BYTES:
        raise ValidationError("Capture file exceeds the 25 MiB analysis limit.")
    name = (file.filename or "").lower()
    if not (name.endswith(".pcap") or name.endswith(".cap") or name.endswith(".pcapng")):
        raise ValidationError("Only .pcap, .cap or .pcapng capture files are accepted.")
    return integrations.analyze_pcap(data)


# ------------------------------------------------------------------ frontend
@app.get("/")
def index():
    return FileResponse(Path(config.FRONTEND_DIR) / "index.html")


if Path(config.FRONTEND_DIR).exists():
    app.mount("/static", StaticFiles(directory=str(config.FRONTEND_DIR)), name="static")
