"""
Supabase Cloud Database Client for MultiCloudSecurity.

Provides cloud persistence for security scans, findings, company policies,
and audit events into Supabase PostgreSQL tables via the PostgREST API.
Zero external pip dependencies required - runs everywhere with standard library urllib.
"""

import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_FILE = PROJECT_ROOT / "data" / "supabase_config.json"


def get_config():
    """Retrieve Supabase URL, key, and project metadata."""
    saved = {}
    if CONFIG_FILE.exists():
        try:
            saved = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            saved = {}

    url = os.environ.get("SUPABASE_URL") or saved.get("url") or ""
    key = os.environ.get("SUPABASE_KEY") or os.environ.get("SUPABASE_ANON_KEY") or saved.get("key") or ""

    # Extract project ref from URL (e.g. https://xyz.supabase.co -> xyz)
    match = re.search(r"https://([a-zA-Z0-9_-]+)\.supabase\.co", url)
    project_ref = match.group(1) if match else ""
    dashboard_url = f"https://supabase.com/dashboard/project/{project_ref}" if project_ref else "https://supabase.com/dashboard"

    return {
        "url": url.rstrip("/"),
        "key": key,
        "project_ref": project_ref,
        "dashboard_url": dashboard_url,
        "configured": bool(url and key),
    }


def save_config(url, key):
    """Save Supabase configuration to disk."""
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "url": url.strip().rstrip("/"),
        "key": key.strip(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    CONFIG_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return get_config()


def _request(path, method="GET", payload=None):
    """Execute authenticated REST request to Supabase PostgREST API."""
    cfg = get_config()
    if not cfg["configured"]:
        raise ValueError("Supabase is not configured. Provide Supabase URL and API Key in Service Connections or Settings.")

    endpoint = f"{cfg['url']}/rest/v1/{path.lstrip('/')}"
    headers = {
        "apikey": cfg["key"],
        "Authorization": f"Bearer {cfg['key']}",
        "Content-Type": "application/json",
        "Prefer": "return=representation, resolution=merge-duplicates",
    }

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(endpoint, data=data, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body.strip() else {}
    except urllib.error.HTTPError as err:
        err_body = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(err_body)
            msg = parsed.get("message") or parsed.get("hint") or err_body
        except Exception:
            msg = err_body
        raise RuntimeError(f"Supabase HTTP {err.code}: {msg}") from err
    except Exception as err:
        raise RuntimeError(f"Supabase request failed: {err}") from err


def test_connection():
    """Verify Supabase connection."""
    cfg = get_config()
    if not cfg["configured"]:
        return {
            "status": "not_configured",
            "message": "Supabase credentials have not been configured yet.",
            "dashboard_url": cfg["dashboard_url"]
        }
    try:
        # Probe root REST schema
        req = urllib.request.Request(
            f"{cfg['url']}/rest/v1/",
            headers={"apikey": cfg["key"], "Authorization": f"Bearer {cfg['key']}"},
            method="GET"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {
                "status": "connected",
                "message": f"Successfully connected to Supabase project ({cfg['project_ref'] or 'custom'})!",
                "project_ref": cfg["project_ref"],
                "dashboard_url": cfg["dashboard_url"]
            }
    except Exception as err:
        return {
            "status": "error",
            "message": f"Supabase connection test failed: {err}",
            "dashboard_url": cfg["dashboard_url"]
        }


def sync_report(report):
    """Sync scan summary into Supabase scan_reports table."""
    summary = report.get("summary", {})
    record = {
        "run_id": report.get("run_id", "unknown"),
        "generated_at": report.get("generated_at", datetime.now(timezone.utc).isoformat()),
        "resource_count": summary.get("resource_count", 0),
        "finding_count": summary.get("finding_count", 0),
        "high_risk_count": summary.get("high_risk_count", 0),
        "average_risk": summary.get("average_risk", 0.0),
        "provider_counts": summary.get("provider_counts", {}),
    }
    return _request("scan_reports", method="POST", payload=record)


def sync_resources(resources):
    """Sync normalized cloud resources into Supabase cloud_resources table."""
    records = []
    now = datetime.now(timezone.utc).isoformat()
    for r in resources:
        records.append({
            "resource_id": r.get("resource_id"),
            "provider": r.get("provider"),
            "resource_type": r.get("resource_type"),
            "region": r.get("metadata", {}).get("region") or r.get("metadata", {}).get("location") or "global",
            "risk_score": r.get("risk_score"),
            "ml_risk_band": (r.get("ml_assessment") or {}).get("risk_band", "LOW"),
            "posture": r.get("posture", "UNKNOWN"),
            "is_demo": bool(r.get("is_demo")),
            "last_scanned_at": now,
        })
    if not records:
        return []
    return _request("cloud_resources", method="POST", payload=records)


def sync_findings(resources):
    """Sync all findings from resources into Supabase security_findings table."""
    records = []
    now = datetime.now(timezone.utc).isoformat()
    for r in resources:
        for f in r.get("findings", []):
            records.append({
                "resource_id": r.get("resource_id"),
                "provider": r.get("provider"),
                "rule": f.get("rule"),
                "severity": f.get("severity", "MEDIUM"),
                "title": f.get("title"),
                "description": f.get("description"),
                "status": "OPEN",
                "detected_at": now,
            })
    if not records:
        return []
    return _request("security_findings", method="POST", payload=records)


def sync_all(report=None):
    """Push the complete active scan, resources, findings, and policies to Supabase."""
    from security.policy_profiles import load_policies

    if report is None:
        report_path = PROJECT_ROOT / "data" / "processed_results.json"
        if report_path.exists():
            report = json.loads(report_path.read_text(encoding="utf-8"))
        else:
            report = {"resources": [], "summary": {}}

    resources = report.get("resources", [])
    synced = {
        "report": False,
        "resources_count": 0,
        "findings_count": 0,
        "policies": False,
    }

    try:
        sync_report(report)
        synced["report"] = True
    except Exception:
        pass

    try:
        sync_resources(resources)
        synced["resources_count"] = len(resources)
    except Exception:
        pass

    try:
        sync_findings(resources)
        synced["findings_count"] = sum(len(r.get("findings", [])) for r in resources)
    except Exception:
        pass

    try:
        policies = load_policies()
        _request("company_policies", method="POST", payload={
            "id": "active_configuration",
            "active_profile": policies.get("active_profile", "standard_enterprise"),
            "config": policies,
            "updated_at": datetime.now(timezone.utc).isoformat()
        })
        synced["policies"] = True
    except Exception:
        pass

    return synced
