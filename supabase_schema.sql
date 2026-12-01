-- ==============================================================================
-- MultiCloudSecurity 2.0 - Supabase PostgreSQL Schema
-- Copy and run this script in the Supabase SQL Editor (https://supabase.com/dashboard/project/_/sql)
-- ==============================================================================

-- 1. Scan Reports Table
CREATE TABLE IF NOT EXISTS public.scan_reports (
    run_id TEXT PRIMARY KEY,
    generated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now()),
    resource_count INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0,
    high_risk_count INTEGER NOT NULL DEFAULT 0,
    average_risk NUMERIC(5,2) DEFAULT 0.00,
    provider_counts JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ DEFAULT timezone('utc'::text, now())
);

-- 2. Cloud Resources Table
CREATE TABLE IF NOT EXISTS public.cloud_resources (
    resource_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    region TEXT DEFAULT 'global',
    risk_score NUMERIC(5,2),
    ml_risk_band TEXT DEFAULT 'LOW',
    posture TEXT DEFAULT 'UNKNOWN',
    is_demo BOOLEAN DEFAULT FALSE,
    last_scanned_at TIMESTAMPTZ DEFAULT timezone('utc'::text, now())
);

-- 3. Security Findings Table
CREATE TABLE IF NOT EXISTS public.security_findings (
    id BIGSERIAL PRIMARY KEY,
    resource_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    status TEXT DEFAULT 'OPEN',
    detected_at TIMESTAMPTZ DEFAULT timezone('utc'::text, now())
);

-- 4. Company Security Policies Table (Personalized Baselines)
CREATE TABLE IF NOT EXISTS public.company_policies (
    id TEXT PRIMARY KEY DEFAULT 'active_configuration',
    active_profile TEXT NOT NULL DEFAULT 'standard_enterprise',
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ DEFAULT timezone('utc'::text, now())
);

-- 5. Audit Events Table
CREATE TABLE IF NOT EXISTS public.audit_events (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ DEFAULT timezone('utc'::text, now()),
    actor TEXT,
    action TEXT NOT NULL,
    target TEXT,
    result TEXT NOT NULL,
    detail TEXT
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_resources_provider ON public.cloud_resources(provider);
CREATE INDEX IF NOT EXISTS idx_findings_resource ON public.security_findings(resource_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON public.security_findings(severity);
CREATE INDEX IF NOT EXISTS idx_audit_created ON public.audit_events(created_at DESC);

-- Enable Row Level Security (RLS)
ALTER TABLE public.scan_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.cloud_resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.company_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;

-- Allow authenticated and anon service access
CREATE POLICY "Allow public read-write for MultiCloudSecurity service" ON public.scan_reports FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "Allow public read-write for MultiCloudSecurity service" ON public.cloud_resources FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "Allow public read-write for MultiCloudSecurity service" ON public.security_findings FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "Allow public read-write for MultiCloudSecurity service" ON public.company_policies FOR ALL USING (true) WITH CHECK (true);
CREATE POLICY "Allow public read-write for MultiCloudSecurity service" ON public.audit_events FOR ALL USING (true) WITH CHECK (true);
