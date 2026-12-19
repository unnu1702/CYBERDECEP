-- AegisDecept Lab PostgreSQL Schema
-- Aligned with the Industrial-Oriented Demonstration Project Plan (Section 6)

CREATE TABLE IF NOT EXISTS websites (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  domain TEXT NOT NULL,
  environment TEXT NOT NULL DEFAULT 'production_demo',
  status TEXT NOT NULL DEFAULT 'online',
  monitoring_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  health TEXT NOT NULL DEFAULT 'healthy',
  last_event_at TIMESTAMPTZ,
  event_sources JSONB NOT NULL DEFAULT '{"web_middleware":true,"auth_logs":true,"api_gateway":true,"decoy_telemetry":true}'::jsonb,
  assigned_decoys JSONB NOT NULL DEFAULT '["opencanary_low","vuln_web_api","cowrie_ssh"]'::jsonb,
  integration_key TEXT NOT NULL,
  total_events_collected INTEGER NOT NULL DEFAULT 0,
  suspicious_events_collected INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS demo_users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('employee', 'customer', 'admin')),
  department TEXT NOT NULL DEFAULT 'General',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS demo_records (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  owner_email TEXT NOT NULL,
  classification TEXT NOT NULL CHECK (classification IN ('public', 'internal', 'restricted')),
  status TEXT NOT NULL DEFAULT 'active',
  summary TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS events (
  event_id TEXT PRIMARY KEY,
  website_id TEXT REFERENCES websites(id) ON DELETE SET NULL,
  website_name TEXT,
  source_label TEXT NOT NULL DEFAULT 'aegis_middleware',
  event_time TIMESTAMPTZ NOT NULL,
  ingestion_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  source_pseudonym TEXT NOT NULL,
  decoy_id TEXT NOT NULL,
  target_service TEXT NOT NULL,
  event_type TEXT NOT NULL,
  features JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS security_alerts (
  id TEXT PRIMARY KEY,
  website_id TEXT NOT NULL,
  website_name TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  stage TEXT NOT NULL,
  source_pseudonym TEXT NOT NULL,
  path TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged')),
  recommended_decoy TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS decoy_interactions (
  id TEXT PRIMARY KEY,
  website_id TEXT NOT NULL,
  website_name TEXT NOT NULL,
  decoy_id TEXT NOT NULL,
  decoy_name TEXT NOT NULL,
  trap_path TEXT NOT NULL,
  action TEXT NOT NULL,
  payload_summary TEXT NOT NULL,
  source_pseudonym TEXT NOT NULL,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS selection_decisions (
  decision_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  logged_at TIMESTAMPTZ NOT NULL,
  selected_decoy TEXT NOT NULL,
  fallback_used BOOLEAN NOT NULL DEFAULT FALSE,
  execution_mode TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  context_version TEXT NOT NULL,
  behaviour_profile JSONB NOT NULL,
  candidates_ranked JSONB NOT NULL,
  rejected_candidates JSONB NOT NULL,
  rationale TEXT NOT NULL,
  decision_latency_ms DOUBLE PRECISION NOT NULL,
  prev_hash TEXT NOT NULL,
  record_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS self_audit_runs (
  run_id TEXT PRIMARY KEY,
  checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  overall_status TEXT NOT NULL,
  passed_count INTEGER NOT NULL,
  total_count INTEGER NOT NULL,
  checks JSONB NOT NULL
);
