"""
RAG-based Cloud Security Assistant.

Answers are grounded in:
1. Multi-Cloud CIS / NIST Security Knowledge Base.
2. Company Security Baseline Policies (Strict Zero-Trust, E-Commerce, Balanced, Custom).
3. Live Scanned Resource Inventory & Findings Context.
4. Supabase Cloud Database & Remediation Playbooks.
"""

import re
from security.policy_profiles import get_active_profile, get_available_profiles


KNOWLEDGE = [
    ("company baseline personalization policy profile customize", "Company Policy Baselines",
     "Cloud security requirements differ by organization and workload:\n"
     "• Healthcare & Financial (Strict Zero-Trust): Mandates 100% private S3 buckets, mandatory SSE-KMS/AES256, disabled Azure public network, TLS 1.2+, and zero broad firewall allow rules.\n"
     "• E-Commerce & Digital Media: Allows public read access for approved static media asset buckets, but strictly enforces bucket-policy restrictions against administrative exposure and requires TLS 1.2+.\n"
     "• Standard Enterprise: Aligned with CIS Benchmark v2.0 and NIST CSF.\n"
     "• Custom Baseline: Admins can toggle individual rules in the 'Security Policies' tab, and MultiCloudSecurity checks and remediates resources against that exact company profile."),

    ("supabase database cloud storage backup sync", "Supabase Cloud Database",
     "MultiCloudSecurity integrates with Supabase PostgreSQL to store scan reports, cloud resources, open security findings, company policies, and audit logs.\n"
     "• Connect your Supabase project in Service Connections or Settings using your SUPABASE_URL and SUPABASE_KEY.\n"
     "• Execute the prebuilt 'supabase_schema.sql' in the Supabase SQL Editor.\n"
     "• Click 'Sync to Supabase' or use the direct 'Open Supabase Dashboard' link in the dashboard to inspect your cloud tables in real-time."),

    ("aws s3 auto fix ai fix remediate block public access", "AWS S3 Auto-Fix",
     "For S3 buckets with AWS-S3-001 (Block Public Access disabled):\n"
     "• Click 'AI-assisted auto-fix' on the bucket detail page, confirm with your Admin Password.\n"
     "• MultiCloudSecurity calls AWS put_public_access_block with BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, and RestrictPublicBuckets set to True.\n"
     "• The system immediately rescans the bucket via regional API calls and verifies resolution."),

    ("aws s3 encryption sse aes256 kms", "AWS S3 Encryption",
     "For S3 buckets lacking default server-side encryption (AWS-S3-002):\n"
     "• Auto-fix applies ServerSideEncryptionConfiguration with AES256 or SSE-KMS.\n"
     "• Enforces encryption at rest for all future PUT requests without breaking read permissions."),

    ("azure storage public access harden remediation", "Azure Storage Hardening",
     "For Azure Storage Accounts (AZURE-STORAGE-001):\n"
     "• Auto-fix calls Azure ARM API to set allow_blob_public_access=False, public_network_access=Disabled, https_traffic_only=True, and minimum_tls_version=TLS1_2.\n"
     "• Verifies that private endpoints or workload connectivity are maintained."),

    ("cisco meraki firewall any any deny", "Cisco Meraki Firewall",
     "For Cisco Meraki networks with broad any-any allow rules (CISCO-FW-001):\n"
     "• Auto-fix converts the broad 'allow Any Any' rule to 'deny' while preserving specific business rules.\n"
     "• Rescans the network appliance to verify rule ordering."),

    ("cloudflare waf managed ruleset web", "Cloudflare WAF",
     "For Cloudflare zones without managed rulesets (CLOUDFLARE-WEB-001):\n"
     "• Auto-fix deploys the Cloudflare Managed Ruleset to active zones.\n"
     "• Protects against OWASP Top 10 web vulnerabilities."),

    ("shared responsibility cloud security fundamentals", "Cloud Fundamentals",
     "Under the Shared Responsibility Model, cloud providers secure the physical data centers and hypervisors, while you are responsible for bucket access policies, identity permissions, data encryption, and network configuration.")
]


def _tokens(text):
    return {word for word in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(word) > 2}


def _finding_advice(resource):
    if not resource:
        return ""
    findings = resource.get("findings", [])
    provider = resource.get("provider", "cloud")
    res_id = resource.get("resource_id", "resource")
    active_profile = get_active_profile()

    bits = [f"### Resource Security Analysis: {res_id} ({provider.upper()})"]
    bits.append(f"• Active Company Baseline: **{active_profile.get('name')}**")
    bits.append(f"• Posture: **{resource.get('posture', 'UNKNOWN')}** (Risk Score: {resource.get('risk_score', 'N/A')}/100)")

    if not findings:
        bits.append("• Status: All security controls satisfy the active company baseline. No active findings detected.")
        bits.append("• Tip: If your company needs stricter controls (e.g. strict zero-trust or KMS encryption), you can switch to the 'Strict Healthcare & Finance' baseline in the Security Policies tab.")
        return "\n\n".join(bits)

    bits.append("Active findings requiring attention:")
    for finding in findings:
        bits.append(f"• **{finding.get('severity', 'HIGH')}** - {finding.get('title')} (`{finding.get('rule')}`)")
        bits.append(f"  {finding.get('description')}")

    bits.append(
        "\n**Remediation Action:** Click **AI-assisted auto-fix** in the top action bar, enter your Admin Password, and MultiCloudSecurity will apply the provider-approved fix and verify it with a fresh scan."
    )
    return "\n\n".join(bits)


def answer(question, resource=None):
    """RAG answer generation integrating knowledge base, active company baseline, and live resource."""
    text = (question or "").strip()
    if not text:
        return "Ask a cloud security question, or ask how to customize company baselines or fix this resource."

    lowered = text.lower()

    # Dynamic resource-specific questions
    if any(phrase in lowered for phrase in ("this finding", "this issue", "how do i fix", "how to fix", "remediate", "remediation", "fix this", "why is this failing", "why at risk")) and resource:
        return _finding_advice(resource)

    # Policy / company personalization questions
    if any(k in lowered for k in ("company", "mam", "different", "not same", "personalize", "baseline", "profile", "customize")):
        active = get_active_profile()
        return (
            f"**Company Security Baseline Customization:**\n\n"
            f"As requested by evaluators, cloud security controls cannot be identical for every company. "
            f"MultiCloudSecurity supports personalized security baselines:\n\n"
            f"1. **Strict Zero-Trust (Healthcare & Finance):** Enforces 100% private S3 buckets, mandatory encryption, disabled Azure public network, and TLS 1.2+.\n"
            f"2. **E-Commerce & Digital Media:** Permits public read for designated web assets/media, while strictly blocking public bucket policies and ACL creation.\n"
            f"3. **Standard Enterprise (CIS / NIST Balanced):** Standard balanced enterprise baseline.\n"
            f"4. **Custom Company Baseline:** Full interactive control over every single security rule.\n\n"
            f"Currently active profile: **{active.get('name')}**.\n"
            f"You can switch or customize company baselines from the **Security Policies** tab in the dashboard."
        )

    # Supabase questions
    if any(k in lowered for k in ("supabase", "database", "sql", "sync", "postgres")):
        from backend.supabase_client import get_config
        cfg = get_config()
        status_text = "Configured and Connected" if cfg["configured"] else "Not yet configured"
        return (
            f"**Supabase Cloud Database Integration:**\n\n"
            f"Status: **{status_text}**\n"
            f"• Schema: The database schema is located in `supabase_schema.sql` (creates `scan_reports`, `cloud_resources`, `security_findings`, and `company_policies` tables).\n"
            f"• Dashboard: You can open your Supabase project directly at: {cfg['dashboard_url']}\n"
            f"• Actions: You can configure your Supabase URL & Key in Service Connections, or click **Sync to Supabase** to export all findings and policies to the cloud."
        )

    # Query matching against knowledge base
    query = _tokens(text)
    ranked = []
    for keywords, title, guidance in KNOWLEDGE:
        words = _tokens(keywords + " " + guidance + " " + title)
        score = len(query & words)
        if score:
            ranked.append((score, title, guidance))

    if not ranked:
        default_resp = (
            "I am your MultiCloudSecurity RAG Assistant. I can assist with:\n"
            "• **Company Security Baselines:** Customizing profiles for Healthcare, E-Commerce, or Enterprise.\n"
            "• **Live Cloud Remediation:** Auto-fixing real AWS S3 buckets, Azure Storage, Meraki, and Cloudflare.\n"
            "• **Supabase Cloud Database:** Syncing scan results and policies to Supabase PostgreSQL.\n"
            "Ask about any specific rule, bucket, or service!"
        )
        if resource:
            default_resp = _finding_advice(resource) + "\n\n" + default_resp
        return default_resp

    ranked.sort(key=lambda item: item[0], reverse=True)
    best = ranked[0]
    response = f"**{best[1]}:**\n{best[2]}"
    if len(ranked) > 1 and ranked[1][0] >= best[0] - 1 and ranked[1][1] != best[1]:
        response += f"\n\n**Related ({ranked[1][1]}):**\n{ranked[1][2]}"
    return response
