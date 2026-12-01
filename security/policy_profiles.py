"""
Company Security Policy Profiles & Baselines.

Enables companies to personalize and decide their security configuration
baselines (e.g., Strict Healthcare/Finance, E-Commerce Public Web, Standard Enterprise, Custom).
The scanner and remediation engine check and fix configurations based on the selected company baseline.
"""

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
POLICIES_FILE = PROJECT_ROOT / "data" / "company_policies.json"

DEFAULT_PROFILES = {
    "strict_healthcare_finance": {
        "id": "strict_healthcare_finance",
        "name": "Strict Zero-Trust (Healthcare & Finance)",
        "description": "Zero public exposure permitted. Strict encryption (AES256/KMS) mandatory. Azure public network disabled. Cisco any-any prohibited. Cloudflare WAF mandatory on all active zones.",
        "industry": "Healthcare, Banking, Financial Services",
        "rules": {
            "s3_block_public_access": True,
            "s3_require_encryption": True,
            "azure_disable_public_network": True,
            "azure_https_only": True,
            "azure_min_tls": "TLS1_2",
            "cisco_prohibit_any_any": True,
            "cloudflare_require_waf": True,
        }
    },
    "web_media_ecommerce": {
        "id": "web_media_ecommerce",
        "name": "E-Commerce & Digital Media (Public Web Allowed)",
        "description": "Permits public read access for web assets and media buckets, while strictly blocking public ACL creation and administrative policies. HTTPS & TLS 1.2+ mandatory.",
        "industry": "Retail, E-Commerce, Media, Marketing",
        "rules": {
            "s3_block_public_access": "policies_only",
            "s3_require_encryption": True,
            "azure_disable_public_network": False,
            "azure_https_only": True,
            "azure_min_tls": "TLS1_2",
            "cisco_prohibit_any_any": True,
            "cloudflare_require_waf": True,
        }
    },
    "standard_enterprise": {
        "id": "standard_enterprise",
        "name": "Standard Enterprise (CIS / NIST Balanced)",
        "description": "Balanced baseline aligned with CIS Benchmarks and NIST CSF. Default security posture for enterprise workloads.",
        "industry": "General Corporate, SaaS, Technology",
        "rules": {
            "s3_block_public_access": True,
            "s3_require_encryption": True,
            "azure_disable_public_network": True,
            "azure_https_only": True,
            "azure_min_tls": "TLS1_2",
            "cisco_prohibit_any_any": True,
            "cloudflare_require_waf": True,
        }
    },
    "custom": {
        "id": "custom",
        "name": "Custom Company Baseline",
        "description": "Fully personalized baseline configured to your organization's exact security and compliance requirements.",
        "industry": "Customized",
        "rules": {
            "s3_block_public_access": True,
            "s3_require_encryption": True,
            "azure_disable_public_network": True,
            "azure_https_only": True,
            "azure_min_tls": "TLS1_2",
            "cisco_prohibit_any_any": True,
            "cloudflare_require_waf": True,
        }
    }
}


def load_policies():
    """Load company policies from disk or return default initialized structure."""
    if not POLICIES_FILE.exists():
        initial = {
            "active_profile": "standard_enterprise",
            "custom_rules": DEFAULT_PROFILES["custom"]["rules"].copy(),
            "companies": {
                "Default": "standard_enterprise",
                "Northstar Commerce": "web_media_ecommerce",
                "Asterion Health Systems": "strict_healthcare_finance",
                "Meridian Financial Group": "strict_healthcare_finance",
                "Cinder Cloud Services": "standard_enterprise",
            }
        }
        POLICIES_FILE.parent.mkdir(parents=True, exist_ok=True)
        POLICIES_FILE.write_text(json.dumps(initial, indent=2), encoding="utf-8")
        return initial

    try:
        data = json.loads(POLICIES_FILE.read_text(encoding="utf-8"))
        if "active_profile" not in data:
            data["active_profile"] = "standard_enterprise"
        return data
    except Exception:
        return {
            "active_profile": "standard_enterprise",
            "custom_rules": DEFAULT_PROFILES["custom"]["rules"].copy(),
            "companies": {}
        }


def save_policies(data):
    """Save policies structure to disk."""
    POLICIES_FILE.parent.mkdir(parents=True, exist_ok=True)
    POLICIES_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def get_available_profiles():
    """Return list of all profile definitions with active marker."""
    data = load_policies()
    active_id = data.get("active_profile", "standard_enterprise")
    profiles = []
    for pid, profile in DEFAULT_PROFILES.items():
        p = profile.copy()
        if pid == "custom" and data.get("custom_rules"):
            p["rules"] = data["custom_rules"]
        p["is_active"] = (pid == active_id)
        profiles.append(p)
    return profiles


def get_active_profile_id():
    """Get the ID string of the active security profile."""
    return load_policies().get("active_profile", "standard_enterprise")


def get_active_profile():
    """Get the currently selected active security profile and its rules."""
    data = load_policies()
    active_id = data.get("active_profile", "standard_enterprise")
    profile = DEFAULT_PROFILES.get(active_id, DEFAULT_PROFILES["standard_enterprise"]).copy()
    if active_id == "custom" and data.get("custom_rules"):
        profile["rules"] = data["custom_rules"]
    return profile


def set_active_profile(profile_id, custom_rules=None):
    """Update the globally active security profile."""
    if profile_id not in DEFAULT_PROFILES:
        raise ValueError(f"Unknown profile: {profile_id}. Choose from: {', '.join(DEFAULT_PROFILES.keys())}")
    data = load_policies()
    data["active_profile"] = profile_id
    if custom_rules and isinstance(custom_rules, dict):
        data["custom_rules"] = custom_rules
    save_policies(data)
    return get_active_profile()


def get_company_profile(company_name=None):
    """Get the effective profile for a specific company or default."""
    data = load_policies()
    company = company_name or "Default"
    profile_id = data.get("companies", {}).get(company) or data.get("active_profile", "standard_enterprise")
    profile = DEFAULT_PROFILES.get(profile_id, DEFAULT_PROFILES["standard_enterprise"]).copy()
    if profile_id == "custom" and data.get("custom_rules"):
        profile["rules"] = data["custom_rules"]
    return profile


def set_company_profile(company_name, profile_id):
    """Assign a specific security profile to a company."""
    if profile_id not in DEFAULT_PROFILES:
        raise ValueError(f"Unknown profile: {profile_id}")
    data = load_policies()
    data.setdefault("companies", {})[company_name] = profile_id
    save_policies(data)
