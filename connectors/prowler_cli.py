"""Run read-only Prowler CLI assessments and normalize CSV results."""

import csv
import json
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

from connectors.provider_credentials import get as get_provider_credentials


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
MAX_FINDINGS = 5000
SUPPORTED_PROVIDERS = {
    "aws": "Amazon Web Services",
    "azure": "Microsoft Azure",
    "gcp": "Google Cloud Platform",
    "kubernetes": "Kubernetes",
    "cloudflare": "Cloudflare",
    "github": "GitHub",
    "m365": "Microsoft 365",
    "googleworkspace": "Google Workspace",
    "oraclecloud": "Oracle Cloud Infrastructure",
    "alibabacloud": "Alibaba Cloud",
}


def prowler_binary():
    configured = os.environ.get("PROWLER_BIN", "").strip()
    if configured:
        configured_path = Path(configured).expanduser()
        if configured_path.is_file():
            return str(configured_path)
        return shutil.which(configured)
    return shutil.which("prowler")


def _provider_environment(provider):
    env = os.environ.copy()

    if provider == "aws":
        credentials = get_provider_credentials("aws")
        if credentials.get("access_key_id") and credentials.get("secret_access_key"):
            env["AWS_ACCESS_KEY_ID"] = credentials["access_key_id"]
            env["AWS_SECRET_ACCESS_KEY"] = credentials["secret_access_key"]
            if credentials.get("session_token"):
                env["AWS_SESSION_TOKEN"] = credentials["session_token"]
        if credentials.get("profile"):
            env["AWS_PROFILE"] = credentials["profile"]
    elif provider == "azure":
        credentials = get_provider_credentials("azure")
        for field, variable in (
            ("tenant_id", "AZURE_TENANT_ID"),
            ("client_id", "AZURE_CLIENT_ID"),
            ("client_secret", "AZURE_CLIENT_SECRET"),
            ("subscription_id", "AZURE_SUBSCRIPTION_ID"),
        ):
            if credentials.get(field):
                env[variable] = credentials[field]

    elif provider == "cloudflare":
        token = get_provider_credentials("cloudflare").get("api_token")
        if token:
            env["CLOUDFLARE_API_TOKEN"] = token

    return env


def _command(provider, output_dir, filename):
    binary = prowler_binary()
    if not binary:
        raise RuntimeError(
            "Prowler CLI is not installed or PROWLER_BIN is not set. "
            "Install Prowler in a Python 3.10–3.13 environment, then set PROWLER_BIN to its executable."
        )

    command = [
        binary,
        provider,
        "--output-formats",
        "csv",
        "--output-directory",
        str(output_dir),
        "--output-filename",
        filename,
        "--no-banner",
        "--no-color",
    ]

    if provider == "aws":
        credentials = get_provider_credentials("aws")
        if credentials.get("profile"):
            command.extend(["--profile", credentials["profile"]])
        if credentials.get("role_arn"):
            command.extend(["--role", credentials["role_arn"]])
        if credentials.get("external_id"):
            command.extend(["--external-id", credentials["external_id"]])
    elif provider == "azure":
        subscription_id = get_provider_credentials("azure").get("subscription_id") or os.environ.get("AZURE_SUBSCRIPTION_ID")
        if subscription_id:
            command.extend(["--subscription-ids", subscription_id])

    return command


def _safe_text(value, limit=1200):
    return " ".join(str(value or "").split())[:limit]


def _normalize_row(row):
    compliance = row.get("COMPLIANCE", "")
    try:
        compliance = json.loads(compliance) if compliance else ""
    except (TypeError, json.JSONDecodeError):
        compliance = _safe_text(compliance, 1000)
    return {
        "provider": _safe_text(row.get("PROVIDER"), 40),
        "check_id": _safe_text(row.get("CHECK_ID"), 160),
        "title": _safe_text(row.get("CHECK_TITLE"), 300),
        "status": _safe_text(row.get("STATUS"), 32).upper(),
        "status_detail": _safe_text(row.get("STATUS_EXTENDED")),
        "severity": _safe_text(row.get("SEVERITY"), 32).title(),
        "service": _safe_text(row.get("SERVICE_NAME"), 120),
        "resource_type": _safe_text(row.get("RESOURCE_TYPE"), 160),
        "resource_id": _safe_text(row.get("RESOURCE_UID") or row.get("RESOURCE_NAME"), 500),
        "resource_name": _safe_text(row.get("RESOURCE_NAME"), 300),
        "region": _safe_text(row.get("REGION"), 80),
        "description": _safe_text(row.get("DESCRIPTION")),
        "risk": _safe_text(row.get("RISK")),
        "remediation": _safe_text(row.get("REMEDIATION_RECOMMENDATION_TEXT")),
        "remediation_url": _safe_text(row.get("REMEDIATION_RECOMMENDATION_URL"), 800),
        "account_uid": _safe_text(row.get("ACCOUNT_UID"), 100),
        "account_name": _safe_text(row.get("ACCOUNT_NAME"), 200),
        "timestamp": _safe_text(row.get("TIMESTAMP"), 80),
        "compliance": compliance,
    }


def scan(provider, timeout_seconds=1800):
    """Run a provider's Prowler checks; the CLI invocation performs no fixes."""
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"Unsupported Prowler provider: {provider}")

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    scan_id = uuid.uuid4().hex
    filename = f"mcs-{provider}-{scan_id}"
    env = _provider_environment(provider)

    with tempfile.TemporaryDirectory(prefix="prowler-", dir=str(DATA_DIR)) as temp_dir:
        output_dir = Path(temp_dir)
        command = _command(provider, output_dir, filename)
        log_path = output_dir / "prowler.log"
        try:
            with log_path.open("w", encoding="utf-8", errors="replace") as log_file:
                result = subprocess.run(
                    command,
                    cwd=str(PROJECT_ROOT),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    timeout=timeout_seconds,
                    check=False,
                    shell=False,
                )
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(f"Prowler {provider} scan exceeded {timeout_seconds // 60} minutes.") from error
        except OSError as error:
            raise RuntimeError(f"Could not start the Prowler CLI: {error}") from error

        report_path = output_dir / f"{filename}.csv"
        if not report_path.is_file():
            log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
            for secret in env.values():
                if isinstance(secret, str) and len(secret) > 8:
                    log_text = log_text.replace(secret, "[redacted]")
            detail = _safe_text(log_text[-1800:])
            if result.returncode == 0:
                detail = detail or "Prowler exited without producing a CSV report."
            raise RuntimeError(detail or f"Prowler exited with code {result.returncode}.")

        rows = []
        total = 0
        counts = {"FAIL": 0, "PASS": 0, "MANUAL": 0, "MUTED": 0, "OTHER": 0}
        with report_path.open("r", encoding="utf-8-sig", newline="") as report_file:
            for row in csv.DictReader(report_file):
                total += 1
                status = _safe_text(row.get("STATUS"), 32).upper()
                counts[status if status in counts else "OTHER"] += 1
                if len(rows) < MAX_FINDINGS:
                    rows.append(_normalize_row(row))

        if result.returncode not in (0, 3):
            raise RuntimeError(f"Prowler exited with code {result.returncode} after writing a report.")

    return {
        "scan_id": scan_id,
        "provider": provider,
        "provider_name": SUPPORTED_PROVIDERS[provider],
        "total": total,
        "counts": counts,
        "findings": rows,
        "truncated": total > len(rows),
        "prowler_exit_code": result.returncode,
    }
