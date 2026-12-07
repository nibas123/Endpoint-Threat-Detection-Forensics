-- =============================================================================
-- ARGUS | Endpoint Threat Detection & Forensics
-- Supabase PostgreSQL Master Schema & Seeding Script
-- Database: postgres | Host: db.xyezqajnjmnlfqjlylbk.supabase.co
-- Student / Lead Investigator: Aarya
-- =============================================================================

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- -----------------------------------------------------------------------------
-- 1. Table: endpoints
-- Windows endpoint fleet inventory and Sysmon sensor telemetry state
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.endpoints (
    id VARCHAR(64) PRIMARY KEY,
    hostname VARCHAR(255) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    os VARCHAR(255) NOT NULL,
    logged_in_user VARCHAR(255) NOT NULL,
    agent_status VARCHAR(64) NOT NULL DEFAULT 'Online',
    agent_version VARCHAR(64) NOT NULL DEFAULT 'v2.4.1-rc3',
    last_heartbeat TIMESTAMPTZ DEFAULT NOW(),
    risk_score INTEGER NOT NULL DEFAULT 0,
    active_incidents_count INTEGER NOT NULL DEFAULT 0,
    cpu_usage NUMERIC(5,2) DEFAULT 0,
    ram_usage NUMERIC(5,2) DEFAULT 0,
    disk_usage NUMERIC(5,2) DEFAULT 0,
    system_info JSONB DEFAULT '{}'::jsonb,
    running_processes JSONB DEFAULT '[]'::jsonb,
    network_connections JSONB DEFAULT '[]'::jsonb,
    is_isolated BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Enable RLS
ALTER TABLE public.endpoints ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow read access to endpoints" 
    ON public.endpoints FOR SELECT 
    TO anon, authenticated 
    USING (true);

CREATE POLICY "Allow manage endpoints for authenticated" 
    ON public.endpoints FOR ALL 
    TO authenticated 
    USING (true) WITH CHECK (true);

-- -----------------------------------------------------------------------------
-- 2. Table: sigma_rules
-- Sigma HQ detection rules catalog mapped to MITRE ATT&CK techniques
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.sigma_rules (
    id VARCHAR(64) PRIMARY KEY,
    rule_id VARCHAR(64) UNIQUE NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    severity VARCHAR(32) NOT NULL DEFAULT 'Medium',
    status VARCHAR(32) NOT NULL DEFAULT 'Active',
    mitre_technique_id VARCHAR(64),
    mitre_technique_name VARCHAR(255),
    mitre_tactic VARCHAR(128),
    log_source VARCHAR(255),
    detection_logic JSONB DEFAULT '{}'::jsonb,
    yaml_definition TEXT,
    trigger_count INTEGER DEFAULT 0,
    last_triggered TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Enable RLS
ALTER TABLE public.sigma_rules ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow read access to sigma_rules" 
    ON public.sigma_rules FOR SELECT 
    TO anon, authenticated 
    USING (true);

CREATE POLICY "Allow manage sigma_rules for authenticated" 
    ON public.sigma_rules FOR ALL 
    TO authenticated 
    USING (true) WITH CHECK (true);

-- -----------------------------------------------------------------------------
-- 3. Table: security_events
-- Sysmon telemetry events (Event IDs 1, 3, 11, 13, 8, 4624)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.security_events (
    id VARCHAR(64) PRIMARY KEY,
    timestamp TIMESTAMPTZ DEFAULT NOW(),
    event_id INTEGER NOT NULL,
    hostname VARCHAR(255) NOT NULL,
    endpoint_id VARCHAR(64) REFERENCES public.endpoints(id) ON DELETE SET NULL,
    category VARCHAR(64) NOT NULL,
    process_name VARCHAR(255),
    process_id INTEGER,
    parent_process_id INTEGER,
    parent_process_name VARCHAR(255),
    command_line TEXT,
    image_path TEXT,
    user_context VARCHAR(255),
    severity VARCHAR(32) NOT NULL DEFAULT 'Informational',
    associated_rule_id VARCHAR(64),
    associated_rule_name VARCHAR(255),
    mitre_technique_id VARCHAR(64),
    mitre_technique_name VARCHAR(255),
    details JSONB DEFAULT '{}'::jsonb,
    is_simulated BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_endpoint ON public.security_events(endpoint_id);
CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON public.security_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_category ON public.security_events(category);

-- Enable RLS
ALTER TABLE public.security_events ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow read access to security_events" 
    ON public.security_events FOR SELECT 
    TO anon, authenticated 
    USING (true);

CREATE POLICY "Allow insert security_events for authenticated" 
    ON public.security_events FOR INSERT 
    TO authenticated 
    WITH CHECK (true);

-- -----------------------------------------------------------------------------
-- 4. Table: incidents
-- Correlated security incidents and multi-stage intrusions
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.incidents (
    id VARCHAR(64) PRIMARY KEY,
    incident_number VARCHAR(64) UNIQUE NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    endpoint_id VARCHAR(64) REFERENCES public.endpoints(id) ON DELETE SET NULL,
    hostname VARCHAR(255) NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'Critical',
    risk_score INTEGER NOT NULL DEFAULT 80,
    status VARCHAR(64) NOT NULL DEFAULT 'Investigating',
    first_observed TIMESTAMPTZ DEFAULT NOW(),
    last_observed TIMESTAMPTZ DEFAULT NOW(),
    correlated_event_ids TEXT[] DEFAULT '{}',
    correlated_rule_ids TEXT[] DEFAULT '{}',
    mitre_techniques JSONB DEFAULT '[]'::jsonb,
    root_cause_hypothesis TEXT,
    analyst_assigned VARCHAR(255) DEFAULT 'Aarya',
    correlation_reason TEXT,
    notes JSONB DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Enable RLS
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow read access to incidents" 
    ON public.incidents FOR SELECT 
    TO anon, authenticated 
    USING (true);

CREATE POLICY "Allow manage incidents for authenticated" 
    ON public.incidents FOR ALL 
    TO authenticated 
    USING (true) WITH CHECK (true);

-- -----------------------------------------------------------------------------
-- 5. Table: forensic_evidence
-- Seized digital artifacts and cryptographic SHA-512 verification logs
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.forensic_evidence (
    id VARCHAR(64) PRIMARY KEY,
    evidence_id VARCHAR(64) UNIQUE NOT NULL,
    incident_id VARCHAR(64) REFERENCES public.incidents(id) ON DELETE SET NULL,
    endpoint_id VARCHAR(64) REFERENCES public.endpoints(id) ON DELETE SET NULL,
    hostname VARCHAR(255) NOT NULL,
    evidence_type VARCHAR(64) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_path TEXT NOT NULL,
    collection_timestamp TIMESTAMPTZ DEFAULT NOW(),
    sha512_hash VARCHAR(128) NOT NULL,
    integrity_status VARCHAR(64) NOT NULL DEFAULT 'Verified (SHA-512 Match)',
    collection_source VARCHAR(255),
    file_size VARCHAR(64),
    is_simulated_demo_value BOOLEAN DEFAULT TRUE,
    artifact_notes TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Enable RLS
ALTER TABLE public.forensic_evidence ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow read access to forensic_evidence" 
    ON public.forensic_evidence FOR SELECT 
    TO anon, authenticated 
    USING (true);

CREATE POLICY "Allow manage forensic_evidence for authenticated" 
    ON public.forensic_evidence FOR ALL 
    TO authenticated 
    USING (true) WITH CHECK (true);

-- -----------------------------------------------------------------------------
-- 6. Table: timeline_events
-- Chronological forensic attack timeline reconstruction events
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.timeline_events (
    id VARCHAR(64) PRIMARY KEY,
    incident_id VARCHAR(64) REFERENCES public.incidents(id) ON DELETE CASCADE,
    timestamp VARCHAR(64) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    phase VARCHAR(64),
    severity VARCHAR(32),
    mitre_technique VARCHAR(255),
    process_name VARCHAR(255),
    pid INTEGER,
    event_ref_id VARCHAR(64),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Enable RLS
ALTER TABLE public.timeline_events ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow read access to timeline_events" 
    ON public.timeline_events FOR SELECT 
    TO anon, authenticated 
    USING (true);

CREATE POLICY "Allow manage timeline_events for authenticated" 
    ON public.timeline_events FOR ALL 
    TO authenticated 
    USING (true) WITH CHECK (true);

-- -----------------------------------------------------------------------------
-- 7. Table: threat_reports
-- Generated forensic reports, endpoint health summaries & executive dossiers
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.threat_reports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    report_type VARCHAR(64) NOT NULL,
    case_ref VARCHAR(64),
    title VARCHAR(255) NOT NULL,
    scope VARCHAR(255),
    generated_by VARCHAR(255) DEFAULT 'Aarya (Lead Forensic Investigator)',
    data JSONB NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Enable RLS
ALTER TABLE public.threat_reports ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow read access to threat_reports" 
    ON public.threat_reports FOR SELECT 
    TO anon, authenticated 
    USING (true);

CREATE POLICY "Allow insert threat_reports for authenticated" 
    ON public.threat_reports FOR INSERT 
    TO authenticated 
    WITH CHECK (true);

-- =============================================================================
-- SEED DATA: Baseline Production Mock Dataset for ARGUS
-- =============================================================================

-- Seed Endpoints
INSERT INTO public.endpoints (id, hostname, ip_address, os, logged_in_user, agent_status, risk_score, active_incidents_count, cpu_usage, ram_usage, disk_usage, system_info)
VALUES 
('ep-001', 'WIN-CLIENT-001', '10.0.4.15', 'Windows 11 Pro 23H2 (Build 22631.3296)', 'corp\\j.miller', 'At Risk', 84, 2, 48, 72, 54, '{"domain": "CORP.INTERNAL", "architecture": "x64-based PC", "uptime": "4 days, 18 hours", "sysmonVersion": "Sysmon v15.11 (Schema 4.90)"}'::jsonb),
('ep-002', 'WIN-FINANCE-002', '10.0.4.22', 'Windows 11 Pro 23H2', 'corp\\finance.m', 'Online', 18, 0, 12, 45, 38, '{"domain": "CORP.INTERNAL", "architecture": "x64-based PC", "uptime": "12 days, 4 hours", "sysmonVersion": "Sysmon v15.11 (Schema 4.90)"}'::jsonb),
('ep-003', 'WIN-ADMIN-003', '10.0.2.5', 'Windows Server 2022 Datacenter', 'corp\\admin.sys', 'Under Investigation', 92, 1, 64, 81, 68, '{"domain": "CORP.INTERNAL", "architecture": "x64-based Server", "uptime": "45 days, 12 hours", "sysmonVersion": "Sysmon v15.11 (Schema 4.90)"}'::jsonb),
('ep-004', 'WIN-DEV-004', '10.0.3.11', 'Windows 11 Enterprise 23H2', 'corp\\dev.ops', 'At Risk', 76, 1, 35, 60, 42, '{"domain": "CORP.INTERNAL", "architecture": "x64-based PC", "uptime": "1 day, 6 hours", "sysmonVersion": "Sysmon v15.11 (Schema 4.90)"}'::jsonb)
ON CONFLICT (id) DO UPDATE SET updated_at = NOW();

-- Seed Incidents
INSERT INTO public.incidents (id, incident_number, title, description, endpoint_id, hostname, severity, risk_score, status, analyst_assigned, root_cause_hypothesis)
VALUES 
('inc-001', 'INC-2026-0842', 'Phishing Macro with Encoded PowerShell Staging and Registry Persistence', 'Suspicious Office macro execution spawned an obfuscated PowerShell process that downloaded a remote executable payload, established an external C2 channel, and wrote persistence to HKCU Run keys.', 'ep-001', 'WIN-CLIENT-001', 'Critical', 94, 'Investigating', 'Aarya (Lead Forensic Investigator)', 'User opened email attachment Q3_Financial_Invoice_Update.docx containing VBA macro with embedded PowerShell invocation.'),
('inc-002', 'INC-2026-0839', 'LSASS Memory Minidump Execution on Domain Controller', 'Sysinternals Procdump invoked against lsass.exe (PID 652) writing full process memory to C:\Users\Public\lsass.dmp.', 'ep-003', 'WIN-ADMIN-003', 'Critical', 96, 'Investigating', 'K. Vance (Senior SOC Analyst)', 'Compromised admin session or remote service execution executing ProcDump to harvest NTLM hashes.'),
('inc-003', 'INC-2026-0835', 'Process Hollow Injection targeting svchost.exe', 'CreateRemoteThread detected from unverified temporary executable into svchost.exe memory space.', 'ep-004', 'WIN-DEV-004', 'Critical', 88, 'Contained', 'Aarya', 'Cross-process thread injection detected via Sysmon Event 8.')
ON CONFLICT (id) DO NOTHING;

-- Seed Forensic Evidence
INSERT INTO public.forensic_evidence (id, evidence_id, incident_id, endpoint_id, hostname, evidence_type, file_name, file_path, sha512_hash, file_size, collection_source, artifact_notes)
VALUES 
('evd-001', 'EVD-WIN001-901', 'inc-001', 'ep-001', 'WIN-CLIENT-001', 'Suspicious Executables', 'update_agent.exe', 'C:\Users\j.miller\AppData\Local\Temp\update_agent.exe', 'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e', '412 KB', 'ARGUS Agent Volatile File Collector', 'Staged binary dropped by obfuscated PowerShell cradle.'),
('evd-002', 'EVD-WIN001-902', 'inc-001', 'ep-001', 'WIN-CLIENT-001', 'Windows Event Logs', 'Sysmon_Operational_Export_WIN001.evtx', 'C:\Windows\System32\Winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx', 'a58f407b78912953de444d3600bf643918d2d66060c4d8d1723bf897df776992e14a9b0c721f58d4b31c0912a8e4d7019f44bc8102a785963e2a7910bc4d31f2', '18.4 MB', 'Sysmon EVTX Collector v15.11', 'Contains Events 1, 3, 11, and 13 detailing process lineage.'),
('evd-003', 'EVD-WIN001-903', 'inc-001', 'ep-001', 'WIN-CLIENT-001', 'Registry Information', 'HKCU_Run_Key_Export.reg', 'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run', 'f482a17088b901bc093e047466cf640c2132a537f717592cfdf3f95ffb96918890ab45ef1289cd673401ef23ab4567891029384756abcdef0123456789abcdef', '4.2 KB', 'Forensic Hive Dumper', 'Persistence entry: WindowsHealthUpdate.'),
('evd-004', 'EVD-WIN003-904', 'inc-002', 'ep-003', 'WIN-ADMIN-003', 'Process Information', 'lsass.dmp', 'C:\Users\Public\lsass.dmp', 'c901a54f8936087b649514e82b7cf09a066911c4714db25439a3e6a982181d2274b1e8f9a0123456789abcdef0123456789abcdef9876543210fedcba9876543', '84.2 MB', 'Disk Artifact Extraction', 'ProcDump artifact targeting LSASS memory space.')
ON CONFLICT (id) DO NOTHING;
