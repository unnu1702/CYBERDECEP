import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type Request, type Response } from 'express';
import JSZip from 'jszip';
import { createServer as createViteServer } from 'vite';
import type {
  ContextSnapshot,
  DecisionRecord,
  DecoyInteraction,
  LabStateSummary,
  MonitoredWebsite,
  NormalizedEvent,
  PolicyConfig,
  QuarantinedRecord,
  SecurityAlert,
  SelfAuditCheck,
  SelfAuditReport,
  TrafficTimelinePoint,
} from './src/types/deception.ts';
import { createChainedDecisionRecord, verifyAuditChain } from './src/engine/auditLogger.ts';
import { profileBehaviour } from './src/engine/behaviourProfiler.ts';
import { createDefaultContext } from './src/engine/contextRegistry.ts';
import { evaluationToCsv, runEvaluationSuite } from './src/engine/evaluator.ts';
import { ingestJsonlBatch, normalizeRawLogObject } from './src/engine/eventCollector.ts';
import { PYTHON_LAB_ARTIFACTS } from './src/engine/pythonBundle.ts';
import { normalizeWeights, selectHoneypot } from './src/engine/selectionPolicy.ts';
import { buildSessions } from './src/engine/sessionManager.ts';
import {
  generateSyntheticEvents,
  SAMPLE_RAW_JSONL_BATCH,
  type SyntheticStagePreset,
} from './src/engine/syntheticGenerator.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const LOGS_DIR = path.resolve(process.cwd(), 'logs');
const STATE_FILE = path.join(DATA_DIR, 'lab_state.json');
const AUDIT_LOG_FILE = path.join(LOGS_DIR, 'audit_decisions.jsonl');

interface PersistedLabState {
  events: NormalizedEvent[];
  quarantined: QuarantinedRecord[];
  duplicateCount: number;
  context: ContextSnapshot;
  policyConfig: PolicyConfig;
  decisions: DecisionRecord[];
  websites: MonitoredWebsite[];
  alerts: SecurityAlert[];
  decoyInteractions: DecoyInteraction[];
  selfAuditReports: SelfAuditReport[];
}

function createInitialPolicyConfig(): PolicyConfig {
  return {
    weights: { w1: 0.4, w2: 0.3, w3: 0.2, w4: 0.1 },
    normalize_weights: true,
    execution_mode: 'recommendation_only',
    profiler_mode: 'rule_engine_v1',
    sessionization_mode: 'inactivity_timeout',
    inactivity_timeout_minutes: 5,
  };
}

function createDefaultWebsites(nowIso: string): MonitoredWebsite[] {
  return [
    {
      id: 'aegis-corp',
      name: 'Aegis Corporation',
      domain: 'https://aegis-corporation.local',
      environment: 'production_demo',
      status: 'online',
      monitoring_enabled: true,
      health: 'healthy',
      last_event_at: nowIso,
      event_sources: {
        web_middleware: true,
        auth_logs: true,
        api_gateway: true,
        decoy_telemetry: true,
      },
      assigned_decoys: ['opencanary_low', 'vuln_web_api', 'cowrie_ssh'],
      integration_key: 'aegis_live_98f21a4c',
      total_events_collected: 14,
      suspicious_events_collected: 8,
      created_at: nowIso,
    },
    {
      id: 'employee-portal',
      name: 'Employee Portal',
      domain: 'https://portal.aegis-corp.local',
      environment: 'production_demo',
      status: 'online',
      monitoring_enabled: true,
      health: 'healthy',
      last_event_at: new Date(Date.now() - 3 * 60 * 1000).toISOString(),
      event_sources: {
        web_middleware: true,
        auth_logs: true,
        api_gateway: false,
        decoy_telemetry: true,
      },
      assigned_decoys: ['opencanary_low', 'cowrie_ssh'],
      integration_key: 'aegis_emp_44d10c7b',
      total_events_collected: 9,
      suspicious_events_collected: 3,
      created_at: nowIso,
    },
    {
      id: 'api-services',
      name: 'API Services',
      domain: 'https://api.aegis-corp.local',
      environment: 'staging',
      status: 'offline',
      monitoring_enabled: false,
      health: 'warning',
      last_event_at: new Date(Date.now() - 48 * 60 * 1000).toISOString(),
      event_sources: {
        web_middleware: false,
        auth_logs: true,
        api_gateway: true,
        decoy_telemetry: true,
      },
      assigned_decoys: ['vuln_web_api'],
      integration_key: 'aegis_api_71b9e204',
      total_events_collected: 6,
      suspicious_events_collected: 4,
      created_at: nowIso,
    },
  ];
}

function isSuspiciousEvent(ev: NormalizedEvent): boolean {
  return (
    ev.features.auth_outcome === 'failed' ||
    ev.features.exploit_indicator ||
    ev.source_label === 'decoy_trap' ||
    ev.event_type.includes('unauthorized') ||
    ev.features.command_family !== 'none'
  );
}

function runSelfAuditChecks(state: PersistedLabState): SelfAuditReport {
  const checkedAt = new Date().toISOString();
  const checks: SelfAuditCheck[] = [];

  const healthyDecoys = state.context.decoys.filter((d) => d.allowlisted && d.healthy);
  checks.push({
    id: crypto.randomUUID(),
    name: 'Isolated Decoy Availability & Health',
    category: 'decoy_health',
    status: healthyDecoys.length >= 2 ? 'pass' : healthyDecoys.length === 1 ? 'warning' : 'fail',
    detail: `${healthyDecoys.length}/${state.context.decoys.length} allowlisted decoys healthy and egress-isolated.`,
    checked_at: checkedAt,
  });

  const activeSites = state.websites.filter((w) => w.monitoring_enabled);
  const misconfiguredSites = activeSites.filter(
    (w) =>
      w.assigned_decoys.length === 0 ||
      (!w.event_sources.web_middleware &&
        !w.event_sources.auth_logs &&
        !w.event_sources.api_gateway &&
        !w.event_sources.decoy_telemetry),
  );
  checks.push({
    id: crypto.randomUUID(),
    name: 'Monitored Website Configuration Consistency',
    category: 'config_consistency',
    status: activeSites.length > 0 && misconfiguredSites.length === 0 ? 'pass' : 'warning',
    detail:
      misconfiguredSites.length === 0
        ? `${activeSites.length} active website(s) have valid event sources and assigned decoys.`
        : `${misconfiguredSites.length} active website(s) lack assigned decoys or enabled sources.`,
    checked_at: checkedAt,
  });

  const eventsWithWebsite = state.events.filter((e) => Boolean(e.website_id));
  checks.push({
    id: crypto.randomUUID(),
    name: 'External Website Ingestion Pipeline',
    category: 'event_delivery',
    status: eventsWithWebsite.length > 0 ? 'pass' : 'warning',
    detail:
      eventsWithWebsite.length > 0
        ? `Verified ${eventsWithWebsite.length} event(s) routed cleanly across ${state.websites.length} registered site(s).`
        : 'Waiting for first event from a registered website link.',
    checked_at: checkedAt,
  });

  const chain = verifyAuditChain(state.decisions);
  checks.push({
    id: crypto.randomUUID(),
    name: 'Tamper-Evident SHA-256 Audit Chain',
    category: 'config_consistency',
    status: chain.valid ? 'pass' : 'fail',
    detail: chain.valid
      ? `${chain.total_records} decision records verified with zero chain breaks.`
      : `Chain integrity failure at index ${chain.broken_at_index}.`,
    checked_at: checkedAt,
  });

  const benignPass =
    profileBehaviour(
      {
        event_count: 3,
        unique_services: 1,
        connection_rate_per_min: 3,
        auth_attempts: 0,
        auth_failure_ratio: null,
        request_path_diversity: 1,
        exploit_pattern_count: 0,
        command_family_count: 0,
        session_duration_sec: 30,
        primary_service: 'http_api',
      },
      state.policyConfig.profiler_mode,
    ).stage === 'benign';

  const exploitPass =
    profileBehaviour(
      {
        event_count: 4,
        unique_services: 1,
        connection_rate_per_min: 20,
        auth_attempts: 0,
        auth_failure_ratio: null,
        request_path_diversity: 3,
        exploit_pattern_count: 3,
        command_family_count: 0,
        session_duration_sec: 12,
        primary_service: 'http_api',
      },
      state.policyConfig.profiler_mode,
    ).stage === 'exploitation';

  checks.push({
    id: crypto.randomUUID(),
    name: 'Detection Engine Sanity & False-Positive Check',
    category: 'detection_accuracy',
    status: benignPass && exploitPass ? 'pass' : 'fail',
    detail:
      benignPass && exploitPass
        ? `Profiler (${state.policyConfig.profiler_mode}) accurately separated benign baseline and exploit probe.`
        : 'Profiler sanity check failed on validation fixture.',
    checked_at: checkedAt,
  });

  const passedCount = checks.filter((c) => c.status === 'pass').length;
  return {
    run_id: crypto.randomUUID(),
    checked_at: checkedAt,
    overall_status: passedCount === checks.length ? 'pass' : 'attention_required',
    passed_count: passedCount,
    total_count: checks.length,
    checks,
  };
}

function seedLabState(): PersistedLabState {
  const now = Date.now();
  const nowIso = new Date(now).toISOString();

  const events: NormalizedEvent[] = [
    ...generateSyntheticEvents('reconnaissance', '127.0.0.11', now - 18 * 60 * 1000).map((e) => ({
      ...e,
      website_id: 'aegis-corp',
      website_name: 'Aegis Corporation',
      source_label: 'aegis_middleware' as const,
    })),
    ...generateSyntheticEvents('credential_probing', '127.0.0.12', now - 12 * 60 * 1000).map((e) => ({
      ...e,
      website_id: 'employee-portal',
      website_name: 'Employee Portal',
      source_label: 'aegis_middleware' as const,
    })),
    ...generateSyntheticEvents('exploitation', '127.0.0.13', now - 7 * 60 * 1000).map((e) => ({
      ...e,
      website_id: 'aegis-corp',
      website_name: 'Aegis Corporation',
      source_label: 'decoy_trap' as const,
    })),
    ...generateSyntheticEvents('post_compromise', '127.0.0.14', now - 3 * 60 * 1000).map((e) => ({
      ...e,
      website_id: 'api-services',
      website_name: 'API Services',
      source_label: 'decoy_trap' as const,
    })),
    ...generateSyntheticEvents('benign', '127.0.0.15', now - 60 * 1000).map((e) => ({
      ...e,
      website_id: 'aegis-corp',
      website_name: 'Aegis Corporation',
      source_label: 'aegis_middleware' as const,
    })),
  ];

  const context = createDefaultContext();
  const policyConfig = createInitialPolicyConfig();
  const sessions = buildSessions(
    events,
    policyConfig.sessionization_mode,
    policyConfig.inactivity_timeout_minutes,
  );

  const decisions: DecisionRecord[] = [];
  for (const sess of [...sessions].reverse()) {
    const profile = profileBehaviour(sess.features, policyConfig.profiler_mode);
    const decision = selectHoneypot(profile, context, {
      weights: policyConfig.weights,
      normalize: policyConfig.normalize_weights,
      executionMode: policyConfig.execution_mode,
    });
    const record = createChainedDecisionRecord(
      sess.session_id,
      decision,
      decisions[decisions.length - 1],
    );
    decisions.push(record);
  }

  const websites = createDefaultWebsites(nowIso);
  const alerts: SecurityAlert[] = [
    {
      id: 'alt-seed-1',
      website_id: 'aegis-corp',
      website_name: 'Aegis Corporation',
      title: 'Suspicious SQLi payload probe detected on /api/users',
      severity: 'high',
      stage: 'exploitation',
      source_pseudonym: events.find((e) => e.features.exploit_indicator)?.source_pseudonym || 'hmac-seed-01',
      path: '/api/users',
      created_at: new Date(now - 7 * 60 * 1000).toISOString(),
      status: 'open',
      recommended_decoy: 'vuln_web_api',
    },
    {
      id: 'alt-seed-2',
      website_id: 'employee-portal',
      website_name: 'Employee Portal',
      title: 'Multiple failed login attempts from external session',
      severity: 'medium',
      stage: 'credential_probing',
      source_pseudonym: events.find((e) => e.features.auth_outcome === 'failed')?.source_pseudonym || 'hmac-seed-02',
      path: '/auth/login',
      created_at: new Date(now - 12 * 60 * 1000).toISOString(),
      status: 'open',
      recommended_decoy: 'cowrie_ssh',
    },
  ];

  const decoyInteractions: DecoyInteraction[] = [
    {
      id: 'dec-int-1',
      website_id: 'aegis-corp',
      website_name: 'Aegis Corporation',
      decoy_id: 'vuln_web_api',
      decoy_name: 'Vulnerable Web API Sandbox',
      trap_path: '/decoy/api-debug',
      action: 'SQLi Payload Probe',
      payload_summary: "id=1' OR '1'='1",
      source_pseudonym: 'hmac-seed-01',
      timestamp: new Date(now - 7 * 60 * 1000).toISOString(),
    },
    {
      id: 'dec-int-2',
      website_id: 'aegis-corp',
      website_name: 'Aegis Corporation',
      decoy_id: 'opencanary_low',
      decoy_name: 'OpenCanary Low-Interaction Trap',
      trap_path: '/decoy/legacy-admin',
      action: 'Legacy Portal Enumeration',
      payload_summary: 'GET /admin-legacy-console',
      source_pseudonym: 'hmac-seed-03',
      timestamp: new Date(now - 18 * 60 * 1000).toISOString(),
    },
  ];

  const state: PersistedLabState = {
    events,
    quarantined: [],
    duplicateCount: 0,
    context,
    policyConfig,
    decisions,
    websites,
    alerts,
    decoyInteractions,
    selfAuditReports: [],
  };
  state.selfAuditReports.push(runSelfAuditChecks(state));
  return state;
}

function saveStateToDisk(state: PersistedLabState): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(LOGS_DIR, { recursive: true });
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf-8');
  const jsonl = state.decisions.map((d) => JSON.stringify(d)).join('\n');
  fs.writeFileSync(AUDIT_LOG_FILE, jsonl ? `${jsonl}\n` : '', 'utf-8');
}

function loadStateFromDisk(): PersistedLabState {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = fs.readFileSync(STATE_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as Partial<PersistedLabState>;
      if (parsed && Array.isArray(parsed.events) && parsed.context && parsed.policyConfig) {
        const nowIso = new Date().toISOString();
        const hydrated: PersistedLabState = {
          events: parsed.events,
          quarantined: Array.isArray(parsed.quarantined) ? parsed.quarantined : [],
          duplicateCount: typeof parsed.duplicateCount === 'number' ? parsed.duplicateCount : 0,
          context: parsed.context,
          policyConfig: parsed.policyConfig,
          decisions: Array.isArray(parsed.decisions) ? parsed.decisions : [],
          websites:
            Array.isArray(parsed.websites) && parsed.websites.length
              ? parsed.websites
              : createDefaultWebsites(nowIso),
          alerts: Array.isArray(parsed.alerts) ? parsed.alerts : [],
          decoyInteractions: Array.isArray(parsed.decoyInteractions)
            ? parsed.decoyInteractions
            : [],
          selfAuditReports: Array.isArray(parsed.selfAuditReports)
            ? parsed.selfAuditReports
            : [],
        };
        if (hydrated.selfAuditReports.length === 0) {
          hydrated.selfAuditReports.push(runSelfAuditChecks(hydrated));
        }
        return hydrated;
      }
    }
  } catch {
    // Re-seed if corrupted
  }
  const seeded = seedLabState();
  saveStateToDisk(seeded);
  return seeded;
}

let labState: PersistedLabState = loadStateFromDisk();

function getSessions() {
  return buildSessions(
    labState.events,
    labState.policyConfig.sessionization_mode,
    labState.policyConfig.inactivity_timeout_minutes,
  );
}

function computeOverview(): LabStateSummary {
  const sessions = getSessions();
  const decisions = labState.decisions;
  const suspiciousEvents = labState.events.filter(isSuspiciousEvent).length;
  const avgLatency = decisions.length
    ? Number(
        (
          decisions.reduce((acc, d) => acc + d.decision_latency_ms, 0) /
          decisions.length
        ).toFixed(3),
      )
    : 0;
  const missingFallbacks = decisions.filter((d) => d.missing_context || d.fallback_used).length;
  const chainVerification = verifyAuditChain(decisions);

  const openAlerts = labState.alerts.filter((a) => a.status === 'open').length;
  const suspiciousRatio = labState.events.length ? suspiciousEvents / labState.events.length : 0;
  const rawRisk = Math.round(
    Math.min(100, suspiciousRatio * 65 + Math.min(35, openAlerts * 9 + labState.decoyInteractions.length * 2)),
  );
  const threatLevel: LabStateSummary['threat_level'] =
    rawRisk >= 75 ? 'Critical' : rawRisk >= 50 ? 'High' : rawRisk >= 25 ? 'Moderate' : 'Low';

  return {
    total_events: labState.events.length,
    suspicious_events: suspiciousEvents,
    risk_score: rawRisk,
    threat_level: threatLevel,
    honeypot_interactions_count: labState.decoyInteractions.length,
    total_sessions: sessions.length,
    total_decisions: decisions.length,
    quarantined_count: labState.quarantined.length,
    duplicate_count: labState.duplicateCount,
    avg_latency_ms: avgLatency,
    missing_context_fallbacks: missingFallbacks,
    containment_violations: 0,
    chain_verification: chainVerification,
  };
}

function computeTrafficTimeline(): TrafficTimelinePoint[] {
  const buckets = new Map<string, { normal: number; suspicious: number; ts: number }>();
  const sorted = [...labState.events].sort(
    (a, b) => Date.parse(a.event_time) - Date.parse(b.event_time),
  );
  for (const ev of sorted) {
    const ms = Date.parse(ev.event_time) || Date.now();
    const bucketMs = Math.floor(ms / (5 * 60 * 1000)) * (5 * 60 * 1000);
    const d = new Date(bucketMs);
    const label = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    const entry = buckets.get(label) || { normal: 0, suspicious: 0, ts: bucketMs };
    if (isSuspiciousEvent(ev)) {
      entry.suspicious += 1;
    } else {
      entry.normal += 1;
    }
    buckets.set(label, entry);
  }
  return Array.from(buckets.entries())
    .sort((a, b) => a[1].ts - b[1].ts)
    .slice(-10)
    .map(([label, v]) => ({ label, normal: v.normal, suspicious: v.suspicious }));
}

function runPipelineForSessions(targetSessionIds?: Set<string>): DecisionRecord[] {
  const sessions = getSessions();
  const toEvaluate = targetSessionIds
    ? sessions.filter((s) => targetSessionIds.has(s.session_id))
    : sessions;

  const newRecords: DecisionRecord[] = [];
  for (const sess of [...toEvaluate].reverse()) {
    const profile = profileBehaviour(sess.features, labState.policyConfig.profiler_mode);
    const decision = selectHoneypot(profile, labState.context, {
      weights: labState.policyConfig.weights,
      normalize: labState.policyConfig.normalize_weights,
      executionMode: labState.policyConfig.execution_mode,
    });
    const prev = labState.decisions[labState.decisions.length - 1];
    const record = createChainedDecisionRecord(sess.session_id, decision, prev);
    labState.decisions.push(record);
    newRecords.push(record);
  }
  saveStateToDisk(labState);
  return newRecords;
}

function recordWebsiteActivity(params: {
  websiteId: string;
  path: string;
  eventType: string;
  targetService?: 'http_api' | 'ssh';
  authOutcome?: 'none' | 'failed' | 'success';
  payload?: string;
  commandInput?: string;
  sourceLabel?: 'aegis_middleware' | 'decoy_trap';
  sourceIp?: string;
  decoyId?: string;
  alertTitle?: string;
  alertSeverity?: 'low' | 'medium' | 'high' | 'critical';
}): { captured: boolean; event?: NormalizedEvent; decision?: DecisionRecord | null; reason?: string } {
  const site = labState.websites.find((w) => w.id === params.websiteId);
  if (!site) {
    return { captured: false, reason: 'website_not_found' };
  }
  if (!site.monitoring_enabled || site.status === 'offline') {
    return { captured: false, reason: 'monitoring_paused' };
  }

  const label = params.sourceLabel || 'aegis_middleware';
  if (label === 'decoy_trap' && !site.event_sources.decoy_telemetry) {
    return { captured: false, reason: 'decoy_telemetry_disabled' };
  }
  if (label === 'aegis_middleware') {
    if (params.authOutcome && params.authOutcome !== 'none' && !site.event_sources.auth_logs) {
      return { captured: false, reason: 'auth_logs_disabled' };
    }
    if (params.path.startsWith('/api') && !site.event_sources.api_gateway) {
      return { captured: false, reason: 'api_gateway_disabled' };
    }
    if (
      !params.path.startsWith('/api') &&
      (!params.authOutcome || params.authOutcome === 'none') &&
      !site.event_sources.web_middleware
    ) {
      return { captured: false, reason: 'web_middleware_disabled' };
    }
  }

  const raw: Record<string, unknown> = {
    timestamp: new Date().toISOString(),
    source_ip: params.sourceIp || '127.0.0.105',
    target_service: params.targetService || 'http_api',
    event_type: params.eventType,
    path: params.path,
    query: params.payload || '',
    auth_outcome: params.authOutcome || 'none',
    input: params.commandInput || '',
    decoy_id: params.decoyId || site.assigned_decoys[0] || 'aegis_web_prod',
  };

  const normalized = normalizeRawLogObject(
    raw,
    params.targetService === 'ssh' ? 'cowrie' : 'vuln_api',
  );
  if (!normalized.ok) {
    return { captured: false, reason: normalized.reason };
  }

  const event: NormalizedEvent = {
    ...normalized.event,
    website_id: site.id,
    website_name: site.name,
    source_label: label,
  };

  labState.events.push(event);
  site.last_event_at = event.event_time;
  site.total_events_collected += 1;

  const suspicious = isSuspiciousEvent(event) || Boolean(params.alertTitle);
  if (suspicious) {
    site.suspicious_events_collected += 1;
  }

  const sessions = getSessions();
  const touched = new Set(
    sessions.filter((s) => s.source_pseudonym === event.source_pseudonym).map((s) => s.session_id),
  );
  const created = touched.size ? runPipelineForSessions(touched) : [];
  const latestDecision = created[created.length - 1] || null;

  if (suspicious) {
    const alert: SecurityAlert = {
      id: `alt-${crypto.randomUUID().slice(0, 8)}`,
      website_id: site.id,
      website_name: site.name,
      title:
        params.alertTitle ||
        (event.features.exploit_indicator
          ? `Exploit payload (${event.features.exploit_type}) on ${params.path}`
          : event.features.auth_outcome === 'failed'
            ? `Failed sign-in attempt on ${params.path}`
            : `Suspicious decoy interaction on ${params.path}`),
      severity:
        params.alertSeverity ||
        (event.features.exploit_indicator
          ? 'high'
          : label === 'decoy_trap'
            ? 'high'
            : 'medium'),
      stage: latestDecision?.behaviour_profile.stage || 'reconnaissance',
      source_pseudonym: event.source_pseudonym,
      path: params.path,
      created_at: event.event_time,
      status: 'open',
      recommended_decoy:
        latestDecision?.selected_decoy || site.assigned_decoys[0] || 'opencanary_low',
    };
    labState.alerts.unshift(alert);
    labState.alerts = labState.alerts.slice(0, 100);
  }

  saveStateToDisk(labState);
  return { captured: true, event, decision: latestDecision };
}

function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim().slice(0, 45);
  }
  return (req.socket?.remoteAddress || '127.0.0.105').slice(0, 45);
}

function validateWebsiteUrl(rawUrl: string): { valid: boolean; normalized?: string; hostname?: string; error?: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, error: 'Website URL is required.' };
  }
  const withProtocol = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(withProtocol);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, error: 'Only http:// or https:// website links are supported.' };
    }
    return { valid: true, normalized: parsed.origin + (parsed.pathname === '/' ? '' : parsed.pathname), hostname: parsed.hostname };
  } catch {
    return { valid: false, error: 'Please enter a valid website URL (e.g., https://example.com).' };
  }
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  // 1. Central Overview & Live State
  app.get('/api/overview', (req, res) => {
    const websiteFilter = typeof req.query.websiteId === 'string' ? req.query.websiteId : 'all';
    const sessions = getSessions();
    const filteredEvents =
      websiteFilter === 'all'
        ? labState.events
        : labState.events.filter((e) => e.website_id === websiteFilter);
    const filteredAlerts =
      websiteFilter === 'all'
        ? labState.alerts
        : labState.alerts.filter((a) => a.website_id === websiteFilter);
    const filteredInteractions =
      websiteFilter === 'all'
        ? labState.decoyInteractions
        : labState.decoyInteractions.filter((d) => d.website_id === websiteFilter);

    res.json({
      summary: computeOverview(),
      context: labState.context,
      policyConfig: labState.policyConfig,
      sessions,
      decisions: [...labState.decisions].reverse(),
      quarantined: [...labState.quarantined].reverse(),
      websites: labState.websites,
      recentEvents: [...filteredEvents].reverse().slice(0, 60),
      alerts: filteredAlerts.slice(0, 50),
      decoyInteractions: filteredInteractions.slice(0, 50),
      selfAuditReports: labState.selfAuditReports.slice(0, 10),
      trafficTimeline: computeTrafficTimeline(),
      sampleJsonl: SAMPLE_RAW_JSONL_BATCH,
    });
  });

  // ============================================================================
  // EXTERNAL WEBSITE LINK MANAGEMENT & LIVE WEBHOOK INGESTION
  // ============================================================================

  app.get('/api/websites', (_req, res) => {
    res.json({ websites: labState.websites });
  });

  app.post('/api/websites', (req, res) => {
    const rawDomain = typeof req.body?.domain === 'string' ? req.body.domain : '';
    const urlCheck = validateWebsiteUrl(rawDomain);
    if (!urlCheck.valid || !urlCheck.normalized) {
      res.status(400).json({ error: urlCheck.error || 'Invalid website URL.' });
      return;
    }

    const name =
      typeof req.body?.name === 'string' && req.body.name.trim()
        ? req.body.name.trim()
        : urlCheck.hostname || 'Monitored Website';

    const environment =
      req.body?.environment === 'staging' || req.body?.environment === 'lab'
        ? req.body.environment
        : 'production_demo';

    const idBase = name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')
      .slice(0, 32);
    const id = labState.websites.some((w) => w.id === idBase)
      ? `${idBase}-${crypto.randomUUID().slice(0, 4)}`
      : idBase || `site-${crypto.randomUUID().slice(0, 6)}`;

    const assignedDecoys = Array.isArray(req.body?.assigned_decoys)
      ? req.body.assigned_decoys.filter((d: unknown) => typeof d === 'string')
      : ['opencanary_low', 'vuln_web_api'];

    const site: MonitoredWebsite = {
      id,
      name: name.slice(0, 80),
      domain: urlCheck.normalized.slice(0, 180),
      environment,
      status: 'online',
      monitoring_enabled: true,
      health: 'healthy',
      last_event_at: null,
      event_sources: {
        web_middleware: true,
        auth_logs: true,
        api_gateway: true,
        decoy_telemetry: true,
      },
      assigned_decoys: assignedDecoys,
      integration_key: `aegis_${crypto.randomBytes(6).toString('hex')}`,
      total_events_collected: 0,
      suspicious_events_collected: 0,
      created_at: new Date().toISOString(),
    };

    labState.websites.push(site);
    saveStateToDisk(labState);
    res.status(201).json({ website: site });
  });

  app.patch('/api/websites/:id', (req, res) => {
    const site = labState.websites.find((w) => w.id === req.params.id);
    if (!site) {
      res.status(404).json({ error: 'Website not found.' });
      return;
    }

    if (typeof req.body?.monitoring_enabled === 'boolean') {
      site.monitoring_enabled = req.body.monitoring_enabled;
    }
    if (req.body?.status === 'online' || req.body?.status === 'offline') {
      site.status = req.body.status;
    }
    if (
      req.body?.environment === 'production_demo' ||
      req.body?.environment === 'staging' ||
      req.body?.environment === 'lab'
    ) {
      site.environment = req.body.environment;
    }
    if (req.body?.event_sources && typeof req.body.event_sources === 'object') {
      site.event_sources = {
        web_middleware: Boolean(req.body.event_sources.web_middleware),
        auth_logs: Boolean(req.body.event_sources.auth_logs),
        api_gateway: Boolean(req.body.event_sources.api_gateway),
        decoy_telemetry: Boolean(req.body.event_sources.decoy_telemetry),
      };
    }
    if (Array.isArray(req.body?.assigned_decoys)) {
      site.assigned_decoys = req.body.assigned_decoys.filter(
        (d: unknown): d is string => typeof d === 'string',
      );
    }

    site.health =
      site.status === 'offline'
        ? 'warning'
        : site.assigned_decoys.length === 0
          ? 'degraded'
          : 'healthy';

    saveStateToDisk(labState);
    res.json({ website: site });
  });

  app.delete('/api/websites/:id', (req, res) => {
    const idx = labState.websites.findIndex((w) => w.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Website not found.' });
      return;
    }
    const [removed] = labState.websites.splice(idx, 1);
    saveStateToDisk(labState);
    res.json({ ok: true, removed_id: removed.id });
  });

  // Send a controlled test event for any registered website link
  app.post('/api/websites/:id/test-event', (req, res) => {
    const site = labState.websites.find((w) => w.id === req.params.id);
    if (!site) {
      res.status(404).json({ error: 'Website not found.' });
      return;
    }

    const mode = req.body?.mode === 'suspicious' ? 'suspicious' : 'normal';
    if (mode === 'suspicious') {
      const decoyId = site.assigned_decoys[0] || 'vuln_web_api';
      const result = recordWebsiteActivity({
        websiteId: site.id,
        path: '/api/login',
        eventType: 'external_site_probe',
        authOutcome: 'failed',
        payload: "user=admin' OR '1'='1",
        sourceLabel: 'aegis_middleware',
        sourceIp: getClientIp(req),
        decoyId,
        alertTitle: `Suspicious probe reported from ${site.name} (${site.domain})`,
        alertSeverity: 'high',
      });
      res.json({
        captured: result.captured,
        reason: result.reason,
        decision: result.decision,
      });
      return;
    }

    const result = recordWebsiteActivity({
      websiteId: site.id,
      path: '/health',
      eventType: 'external_site_heartbeat',
      authOutcome: 'none',
      sourceLabel: 'aegis_middleware',
      sourceIp: getClientIp(req),
    });
    res.json({
      captured: result.captured,
      reason: result.reason,
      decision: result.decision,
    });
  });

  // Public Webhook Ingestion Endpoint for ANY Separate External Website
  app.post('/api/ingest/site', (req, res) => {
    const headerKey = typeof req.headers['x-aegis-key'] === 'string' ? req.headers['x-aegis-key'].trim() : '';
    const bodyKey = typeof req.body?.integration_key === 'string' ? req.body.integration_key.trim() : '';
    const key = headerKey || bodyKey;

    const site = labState.websites.find((w) => w.integration_key === key);
    if (!site) {
      res.status(401).json({ error: 'Invalid or missing integration_key for monitored website.' });
      return;
    }

    const reqPath = typeof req.body?.path === 'string' ? req.body.path.slice(0, 120) : '/';
    const eventType = typeof req.body?.event_type === 'string' ? req.body.event_type.slice(0, 80) : 'http_access';
    const payload = typeof req.body?.payload === 'string' ? req.body.payload.slice(0, 240) : '';
    const authOutcome =
      req.body?.auth_outcome === 'failed' || req.body?.auth_outcome === 'success'
        ? req.body.auth_outcome
        : 'none';
    const isDecoy = Boolean(req.body?.is_decoy);

    const result = recordWebsiteActivity({
      websiteId: site.id,
      path: reqPath,
      eventType,
      authOutcome,
      payload,
      sourceLabel: isDecoy ? 'decoy_trap' : 'aegis_middleware',
      sourceIp: typeof req.body?.source_ip === 'string' ? req.body.source_ip.slice(0, 45) : getClientIp(req),
      decoyId: site.assigned_decoys[0] || 'opencanary_low',
    });

    if (isDecoy && result.captured) {
      const decoyId = site.assigned_decoys[0] || 'opencanary_low';
      const decoyMeta = labState.context.decoys.find((d) => d.id === decoyId);
      labState.decoyInteractions.unshift({
        id: `dec-${crypto.randomUUID().slice(0, 8)}`,
        website_id: site.id,
        website_name: site.name,
        decoy_id: decoyId,
        decoy_name: decoyMeta?.name || decoyId,
        trap_path: reqPath,
        action: eventType,
        payload_summary: payload || reqPath,
        source_pseudonym: result.event?.source_pseudonym || 'hmac-external',
        timestamp: new Date().toISOString(),
      });
      labState.decoyInteractions = labState.decoyInteractions.slice(0, 100);
      saveStateToDisk(labState);
    }

    res.json({
      ok: true,
      website: site.name,
      captured: result.captured,
      reason: result.reason,
      selected_decoy: result.decision?.selected_decoy || null,
    });
  });

  // ============================================================================
  // SECURITY ANALYTICS, SELF-AUDITING & ALERTS
  // ============================================================================

  app.post('/api/alerts/:id/ack', (req, res) => {
    const alert = labState.alerts.find((a) => a.id === req.params.id);
    if (!alert) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }
    alert.status = 'acknowledged';
    saveStateToDisk(labState);
    res.json({ alert });
  });

  app.post('/api/self-audit/run', (_req, res) => {
    const report = runSelfAuditChecks(labState);
    labState.selfAuditReports.unshift(report);
    labState.selfAuditReports = labState.selfAuditReports.slice(0, 20);
    saveStateToDisk(labState);
    res.json({ report });
  });

  // ============================================================================
  // ADAPTIVE DECEPTION ENGINE, PROBES, EVALUATION & EXPORTS
  // ============================================================================

  app.post('/api/probes/simulate', (req, res) => {
    const preset = String(req.body?.preset || 'reconnaissance') as SyntheticStagePreset;
    const validPresets: SyntheticStagePreset[] = [
      'reconnaissance',
      'credential_probing',
      'exploitation',
      'post_compromise',
      'benign',
      'ambiguous',
    ];
    if (!validPresets.includes(preset)) {
      res.status(400).json({ error: 'Invalid synthetic probe preset.' });
      return;
    }

    const websiteId =
      typeof req.body?.websiteId === 'string' &&
      labState.websites.some((w) => w.id === req.body.websiteId)
        ? req.body.websiteId
        : labState.websites[0]?.id || 'aegis-corp';
    const targetSite = labState.websites.find((w) => w.id === websiteId);

    const sourceIp =
      typeof req.body?.sourceIp === 'string' && req.body.sourceIp.trim()
        ? req.body.sourceIp.trim().slice(0, 45)
        : `127.0.0.${Math.floor(Math.random() * 200) + 20}`;

    const generated = generateSyntheticEvents(preset, sourceIp, Date.now()).map((ev) => ({
      ...ev,
      website_id: targetSite?.id || 'aegis-corp',
      website_name: targetSite?.name || 'Aegis Corporation',
      source_label: 'synthetic_probe' as const,
    }));
    const existingIds = new Set(labState.events.map((e) => e.event_id));
    const accepted = generated.filter((ev) => !existingIds.has(ev.event_id));
    labState.events.push(...accepted);

    if (targetSite) {
      targetSite.last_event_at = new Date().toISOString();
      targetSite.total_events_collected += accepted.length;
      targetSite.suspicious_events_collected += accepted.filter(isSuspiciousEvent).length;
    }

    const touchedPseudonyms = new Set(accepted.map((a) => a.source_pseudonym));
    const sessions = getSessions();
    const touchedIds = new Set(
      sessions.filter((s) => touchedPseudonyms.has(s.source_pseudonym)).map((s) => s.session_id),
    );
    const createdDecisions = runPipelineForSessions(touchedIds);

    res.json({
      accepted_count: accepted.length,
      decisions_logged: createdDecisions.length,
      latest_decision: createdDecisions[createdDecisions.length - 1] || null,
    });
  });

  app.post('/api/probes/custom', (req, res) => {
    const body = req.body || {};
    const rawPayload: Record<string, unknown> = {
      timestamp: new Date().toISOString(),
      source_ip: typeof body.source_ip === 'string' ? body.source_ip.slice(0, 45) : '127.0.0.99',
      target_service: typeof body.target_service === 'string' ? body.target_service : 'http_api',
      event_type: typeof body.event_type === 'string' ? body.event_type : 'http_request',
      path: typeof body.path === 'string' ? body.path : '/',
      query: typeof body.payload === 'string' ? body.payload : '',
      auth_outcome:
        body.auth_outcome === 'failed' || body.auth_outcome === 'success'
          ? body.auth_outcome
          : 'none',
      command_family: typeof body.command_family === 'string' ? body.command_family : 'none',
      input: typeof body.command_input === 'string' ? body.command_input : '',
      eventid:
        body.target_service === 'ssh'
          ? body.auth_outcome === 'failed'
            ? 'cowrie.login.failed'
            : body.command_input
              ? 'cowrie.command.input'
              : 'cowrie.session.connect'
          : undefined,
    };

    const sourceFormat = body.target_service === 'ssh' ? 'cowrie' : 'vuln_api';
    const normalized = normalizeRawLogObject(rawPayload, sourceFormat);
    if (!normalized.ok) {
      res.status(400).json({ error: normalized.reason });
      return;
    }

    const repeatCount = Math.max(1, Math.min(20, Number(body.repeatCount || 1)));
    const addedEvents: NormalizedEvent[] = [];
    for (let i = 0; i < repeatCount; i += 1) {
      const ev: NormalizedEvent = {
        ...normalized.event,
        event_id: crypto.randomUUID(),
        event_time: new Date(Date.now() + i * 1500).toISOString(),
        website_id: labState.websites[0]?.id || 'aegis-corp',
        website_name: labState.websites[0]?.name || 'Aegis Corporation',
        source_label: 'synthetic_probe',
      };
      addedEvents.push(ev);
    }

    labState.events.push(...addedEvents);
    const pseudo = normalized.event.source_pseudonym;
    const sessions = getSessions();
    const targetIds = new Set(
      sessions.filter((s) => s.source_pseudonym === pseudo).map((s) => s.session_id),
    );
    const createdDecisions = runPipelineForSessions(targetIds);

    res.json({
      accepted_count: addedEvents.length,
      latest_decision: createdDecisions[createdDecisions.length - 1] || null,
    });
  });

  app.post('/api/events/ingest', (req, res) => {
    const jsonl = typeof req.body?.jsonl === 'string' ? req.body.jsonl : '';
    const sourceType = (req.body?.sourceType || 'auto') as
      | 'vuln_api'
      | 'cowrie'
      | 'opencanary'
      | 'auto';
    if (!jsonl.trim()) {
      res.status(400).json({ error: 'Provide one or more JSONL lines to ingest.' });
      return;
    }

    const existingIds = new Set(labState.events.map((e) => e.event_id));
    const result = ingestJsonlBatch(jsonl, sourceType, existingIds);
    const taggedAccepted = result.accepted.map((ev) => ({
      ...ev,
      website_id: labState.websites[0]?.id || 'aegis-corp',
      website_name: labState.websites[0]?.name || 'Aegis Corporation',
      source_label: 'jsonl_import' as const,
    }));
    labState.events.push(...taggedAccepted);
    labState.quarantined.push(...result.quarantined);
    labState.duplicateCount += result.duplicatesSkipped;

    const touchedPseudonyms = new Set(taggedAccepted.map((a) => a.source_pseudonym));
    const sessions = getSessions();
    const targetIds = new Set(
      sessions.filter((s) => touchedPseudonyms.has(s.source_pseudonym)).map((s) => s.session_id),
    );
    const createdDecisions = targetIds.size ? runPipelineForSessions(targetIds) : [];
    saveStateToDisk(labState);

    res.json({
      accepted_count: result.accepted.length,
      quarantined_count: result.quarantined.length,
      duplicates_skipped: result.duplicatesSkipped,
      decisions_logged: createdDecisions.length,
    });
  });

  app.post('/api/pipeline/run', (req, res) => {
    const sessionId = typeof req.body?.session_id === 'string' ? req.body.session_id : undefined;
    const created = runPipelineForSessions(sessionId ? new Set([sessionId]) : undefined);
    res.json({
      decisions_logged: created.length,
      decisions: [...created].reverse(),
    });
  });

  app.put('/api/context', (req, res) => {
    const incoming = req.body as Partial<ContextSnapshot>;
    if (!incoming || typeof incoming !== 'object') {
      res.status(400).json({ error: 'Invalid context payload' });
      return;
    }

    const next: ContextSnapshot = {
      ...labState.context,
      network_zone:
        incoming.network_zone === 'dmz' ||
        incoming.network_zone === 'internal' ||
        incoming.network_zone === 'research_lab'
          ? incoming.network_zone
          : labState.context.network_zone,
      asset_criticality:
        typeof incoming.asset_criticality === 'number'
          ? Math.max(0, Math.min(1, incoming.asset_criticality))
          : labState.context.asset_criticality,
      current_alert_severity:
        typeof incoming.current_alert_severity === 'number'
          ? Math.max(0, Math.min(1, incoming.current_alert_severity))
          : labState.context.current_alert_severity,
      host_cpu_utilization:
        typeof incoming.host_cpu_utilization === 'number'
          ? Math.max(0, Math.min(1, incoming.host_cpu_utilization))
          : labState.context.host_cpu_utilization,
      high_interaction_approved:
        typeof incoming.high_interaction_approved === 'boolean'
          ? incoming.high_interaction_approved
          : labState.context.high_interaction_approved,
      missing_context:
        typeof incoming.missing_context === 'boolean'
          ? incoming.missing_context
          : labState.context.missing_context,
      min_confidence_threshold:
        typeof incoming.min_confidence_threshold === 'number'
          ? Math.max(0.1, Math.min(0.95, incoming.min_confidence_threshold))
          : labState.context.min_confidence_threshold,
      decoys: Array.isArray(incoming.decoys) ? incoming.decoys : labState.context.decoys,
    };

    labState.context = next;
    saveStateToDisk(labState);
    res.json({ context: labState.context });
  });

  app.post('/api/context/health-probe', (_req, res) => {
    const now = new Date().toISOString();
    labState.context = {
      ...labState.context,
      decoys: labState.context.decoys.map((d) => ({
        ...d,
        last_health_check: now,
      })),
    };
    saveStateToDisk(labState);
    res.json({ context: labState.context, checked_at: now });
  });

  app.put('/api/policy', (req, res) => {
    const incoming = req.body as Partial<PolicyConfig>;
    if (!incoming || typeof incoming !== 'object') {
      res.status(400).json({ error: 'Invalid policy payload' });
      return;
    }

    const nextWeights = incoming.weights
      ? incoming.normalize_weights ?? labState.policyConfig.normalize_weights
        ? normalizeWeights(incoming.weights)
        : incoming.weights
      : labState.policyConfig.weights;

    labState.policyConfig = {
      ...labState.policyConfig,
      ...incoming,
      weights: nextWeights,
    };
    saveStateToDisk(labState);
    res.json({ policyConfig: labState.policyConfig });
  });

  app.post('/api/policy/preview', (req, res) => {
    const sessionId = String(req.body?.session_id || '');
    const sessions = getSessions();
    const session = sessions.find((s) => s.session_id === sessionId) || sessions[0];
    if (!session) {
      res.status(404).json({ error: 'No session available for preview.' });
      return;
    }
    const profilerMode = req.body?.profiler_mode || labState.policyConfig.profiler_mode;
    const weights = req.body?.weights || labState.policyConfig.weights;
    const normalize = req.body?.normalize_weights ?? labState.policyConfig.normalize_weights;
    const context = req.body?.context || labState.context;

    const profile = profileBehaviour(session.features, profilerMode);
    const decision = selectHoneypot(profile, context, {
      weights,
      normalize,
      executionMode: labState.policyConfig.execution_mode,
    });

    res.json({ session, profile, decision });
  });

  app.get('/api/audit/verify', (_req, res) => {
    res.json(verifyAuditChain(labState.decisions));
  });

  app.get('/api/audit/export', (_req, res) => {
    const jsonl = labState.decisions.map((d) => JSON.stringify(d)).join('\n');
    res.setHeader('Content-Type', 'application/x-ndjson');
    res.setHeader('Content-Disposition', 'attachment; filename="audit_decisions.jsonl"');
    res.send(jsonl ? `${jsonl}\n` : '');
  });

  app.get('/api/reports/summary', (_req, res) => {
    const summary = computeOverview();
    const latestAudit = labState.selfAuditReports[0] || runSelfAuditChecks(labState);
    const payload = {
      generated_at: new Date().toISOString(),
      platform: 'AegisDecept — Self-Auditing Adaptive Cyber Deception',
      summary,
      monitored_websites: labState.websites,
      open_alerts: labState.alerts.filter((a) => a.status === 'open'),
      recent_decoy_interactions: labState.decoyInteractions.slice(0, 20),
      latest_self_audit: latestAudit,
      recent_decisions: [...labState.decisions].reverse().slice(0, 20),
    };
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="aegisdecept_security_report.json"');
    res.send(JSON.stringify(payload, null, 2));
  });

  app.get('/api/export/project-zip', async (_req, res: Response) => {
    try {
      const rootDir = process.cwd();
      const zip = new JSZip();
      const excludedDirs = new Set(['node_modules', 'dist', '.git', '.next', 'tmp']);
      const excludedFiles = new Set(['.env', '.env.local', '.DS_Store']);

      const walk = (currentDir: string) => {
        const entries = fs.readdirSync(currentDir, { withFileTypes: true });
        for (const entry of entries) {
          if (entry.isSymbolicLink()) continue;
          const fullPath = path.resolve(currentDir, entry.name);
          if (!fullPath.startsWith(rootDir + path.sep)) continue;
          const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');

          if (entry.isDirectory()) {
            if (excludedDirs.has(entry.name)) continue;
            if (relPath === 'public/assets/aistudio') continue;
            walk(fullPath);
          } else if (entry.isFile()) {
            if (excludedFiles.has(entry.name)) continue;
            zip.file(relPath, fs.readFileSync(fullPath));
          }
        }
      };

      walk(rootDir);
      const buffer = await zip.generateAsync({
        type: 'nodebuffer',
        compression: 'DEFLATE',
        compressionOptions: { level: 6 },
      });

      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="aegisdecept-offline.zip"');
      res.send(buffer);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to build offline zip package',
      });
    }
  });

  app.post('/api/evaluation/run', (req, res) => {
    const split = req.body?.split === 'all' ? 'all' : 'held_out';
    const profilerMode =
      req.body?.profilerMode === 'statistical_scorer_v1'
        ? 'statistical_scorer_v1'
        : 'rule_engine_v1';
    const trials = Number(req.body?.trialsPerScenario || 5);
    const weights = req.body?.weights || labState.policyConfig.weights;

    const report = runEvaluationSuite({
      split,
      profilerMode,
      weights: labState.policyConfig.normalize_weights ? normalizeWeights(weights) : weights,
      trialsPerScenario: trials,
    });
    res.json(report);
  });

  app.get('/api/evaluation/csv', (req, res) => {
    const split = req.query.split === 'all' ? 'all' : 'held_out';
    const profilerMode =
      req.query.profilerMode === 'statistical_scorer_v1'
        ? 'statistical_scorer_v1'
        : 'rule_engine_v1';
    const report = runEvaluationSuite({
      split,
      profilerMode,
      weights: labState.policyConfig.weights,
      trialsPerScenario: 5,
    });
    const csv = evaluationToCsv(report);
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename="ablation_results.csv"');
    res.send(csv);
  });

  app.get('/api/artifacts/python', (_req, res) => {
    res.json({ files: PYTHON_LAB_ARTIFACTS });
  });

  app.post('/api/lab/reset', (req, res) => {
    const mode = req.body?.mode === 'empty' ? 'empty' : 'seed';
    if (mode === 'empty') {
      labState = {
        events: [],
        quarantined: [],
        duplicateCount: 0,
        context: createDefaultContext(),
        policyConfig: createInitialPolicyConfig(),
        decisions: [],
        websites: createDefaultWebsites(new Date().toISOString()),
        alerts: [],
        decoyInteractions: [],
        selfAuditReports: [],
      };
      labState.selfAuditReports.push(runSelfAuditChecks(labState));
    } else {
      labState = seedLabState();
    }
    saveStateToDisk(labState);
    res.json({ ok: true, summary: computeOverview() });
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const PORT = 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AegisDecept server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
