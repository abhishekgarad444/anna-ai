"""Security monitoring for explicitly authorized assets (spec section 19).

Honesty rule: ANNA AI does NOT claim continuous monitoring. Checks run when
the user presses "Run check now" (or when an external scheduler calls the
run endpoint). Each run performs real checks — HTTPS availability, response
status, certificate expiry, basic header presence, DNS answers — and stores
a timestamped result so changes can be observed over time.
"""
import json

from . import checks
from .db import get_conn, now_iso, row_to_dict
from .security import validate_url


def create_job(asset_url: str, check_types: list[str], authorization_confirmed: bool) -> dict:
    if not authorization_confirmed:
        from .security import ValidationError

        raise ValidationError(
            "Authorization confirmation is required to monitor an asset."
        )
    url = validate_url(asset_url)
    allowed = {"availability", "certificate", "headers", "dns"}
    chosen = [c for c in check_types if c in allowed] or ["availability", "certificate"]
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO monitoring_jobs (asset_url, checks, status, created_at, authorization_confirmed) VALUES (?, ?, 'active', ?, 1)",
            (url, json.dumps(chosen), now_iso()),
        )
        job_id = cur.lastrowid
    return get_job(job_id)


def get_job(job_id: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM monitoring_jobs WHERE id = ?", (job_id,)).fetchone()
    return row_to_dict(row)


def list_jobs() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM monitoring_jobs ORDER BY id DESC").fetchall()
    return [row_to_dict(r) for r in rows]


def set_status(job_id: int, status: str) -> dict | None:
    with get_conn() as conn:
        conn.execute("UPDATE monitoring_jobs SET status = ? WHERE id = ?", (status, job_id))
    return get_job(job_id)


def run_job(job_id: int) -> dict:
    job = get_job(job_id)
    if job is None:
        raise KeyError("Monitoring job not found")
    url = job["asset_url"]
    from urllib.parse import urlparse

    host = urlparse(url).hostname
    results: dict = {"asset_url": url, "run_at": now_iso()}
    chosen = job.get("checks") or []
    if "availability" in chosen or "headers" in chosen:
        fetched = checks.safe_fetch(url)
        results["http_status"] = fetched["status_code"]
        results["final_url"] = fetched["final_url"]
        results["response_time_ms"] = fetched["response_time_ms"]
        if "headers" in chosen:
            analyzed = checks.analyze_headers(fetched["headers"])
            results["missing_headers"] = [h["header"] for h in analyzed if h["status"] == "missing"]
    if "certificate" in chosen and url.startswith("https://"):
        ssl_res = checks.check_ssl(host)
        results["certificate"] = {
            "valid": ssl_res.get("valid"),
            "days_remaining": ssl_res.get("days_remaining"),
            "valid_to": ssl_res.get("valid_to"),
            "error": ssl_res.get("error"),
        }
    if "dns" in chosen:
        dns_res = checks.check_dns(host)
        results["dns_records"] = dns_res["records"]
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO monitoring_results (job_id, run_at, results) VALUES (?, ?, ?)",
            (job_id, results["run_at"], json.dumps(results)),
        )
        conn.execute(
            "UPDATE monitoring_jobs SET last_run_at = ? WHERE id = ?",
            (results["run_at"], job_id),
        )
    return results


def job_history(job_id: int) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM monitoring_results WHERE job_id = ? ORDER BY id DESC LIMIT 100",
            (job_id,),
        ).fetchall()
    return [row_to_dict(r) for r in rows]
