"""AWS S3 Security Rule Evaluation against Personalized Company Baselines."""

from security.policy_profiles import get_active_profile, get_company_profile


def check_s3_security(resource, profile=None):
    findings = []
    security = resource.get("security", {})
    metadata = resource.get("metadata", {})
    company = metadata.get("company_name")

    if profile is None:
        profile = get_company_profile(company) if company else get_active_profile()

    rules = profile.get("rules", {})
    s3_bpa_policy = rules.get("s3_block_public_access", True)
    require_enc = rules.get("s3_require_encryption", True)

    pab = metadata.get("public_access_block") or {}
    exposure_val = security.get("exposure", 0.0)

    # 1. Block Public Access Evaluation
    if s3_bpa_policy is True:
        # Strict / Enterprise: all 4 controls required
        if exposure_val == 1.0 or (pab and any(pab.get(k) is False for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))):
            findings.append({
                "provider": "aws",
                "resource_id": resource.get("resource_id"),
                "rule": "AWS-S3-001",
                "severity": "HIGH",
                "title": "S3 Block Public Access is not fully enabled",
                "description": f"Under company baseline '{profile.get('name')}', all four S3 Block Public Access controls must be enabled to prevent public data exposure.",
                "policy_profile": profile.get("name"),
            })
    elif s3_bpa_policy == "policies_only":
        # E-Commerce / Media: allow public read only if bucket policies are blocked
        policy_blocked = pab.get("BlockPublicPolicy", True) and pab.get("RestrictPublicBuckets", True)
        if not policy_blocked:
            findings.append({
                "provider": "aws",
                "resource_id": resource.get("resource_id"),
                "rule": "AWS-S3-001",
                "severity": "MEDIUM",
                "title": "S3 Public Bucket Policies are not restricted",
                "description": f"Under '{profile.get('name')}', static media read is allowed, but public bucket policies must be blocked to prevent arbitrary public access grants.",
                "policy_profile": profile.get("name"),
            })

    # 2. Server-Side Encryption Evaluation
    if require_enc and security.get("encryption", 0.0) == 1.0:
        findings.append({
            "provider": "aws",
            "resource_id": resource.get("resource_id"),
            "rule": "AWS-S3-002",
            "severity": "HIGH",
            "title": "S3 Server-Side Encryption is disabled",
            "description": f"Company policy '{profile.get('name')}' requires default server-side encryption (SSE-S3 or SSE-KMS) on all buckets.",
            "policy_profile": profile.get("name"),
        })

    return findings
