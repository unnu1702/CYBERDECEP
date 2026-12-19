export type BehaviourStage =
  | 'reconnaissance'
  | 'credential_probing'
  | 'exploitation'
  | 'post_compromise'
  | 'benign'
  | 'unknown';

export type ProfilerMode = 'rule_engine_v1' | 'statistical_scorer_v1';

export type SessionizationMode = 'inactivity_timeout' | 'fixed_bucket';

export type NetworkZone = 'dmz' | 'internal' | 'research_lab';

export type DecoyTier = 'low' | 'medium' | 'high';

export type ExecutionMode = 'recommendation_only' | 'active_orchestration';

export interface EventFeatures {
  path: string;
  path_category: string;
  auth_outcome: 'none' | 'failed' | 'success';
  exploit_indicator: boolean;
  exploit_type: string;
  command_family: string;
}

export interface NormalizedEvent {
  schema_version: string;
  event_id: string;
  event_time: string;
  ingestion_time: string;
  source_pseudonym: string;
  decoy_id: string;
  target_service: string;
  event_type: string;
  session_id?: string;
  website_id?: string;
  website_name?: string;
  source_label?: 'aegis_middleware' | 'decoy_trap' | 'synthetic_probe' | 'jsonl_import';
  features: EventFeatures;
}

export interface QuarantinedRecord {
  id: string;
  quarantined_at: string;
  source_format: string;
  reason: string;
  raw_line: string;
}

export interface SessionFeatures {
  event_count: number;
  unique_services: number;
  connection_rate_per_min: number;
  auth_attempts: number;
  auth_failure_ratio: number | null;
  request_path_diversity: number;
  exploit_pattern_count: number;
  command_family_count: number;
  session_duration_sec: number;
  primary_service: string;
}

export interface SessionRecord {
  session_id: string;
  source_pseudonym: string;
  first_seen: string;
  last_seen: string;
  event_count: number;
  sessionization_mode: SessionizationMode;
  features: SessionFeatures;
  events: NormalizedEvent[];
}

export interface DecoyDefinition {
  id: string;
  name: string;
  tier: DecoyTier;
  services: string[];
  zones: NetworkZone[];
  allowlisted: boolean;
  healthy: boolean;
  telemetry_value: number;
  cost_risk: number;
  last_health_check: string;
  port_binding: string;
}

export interface ContextSnapshot {
  context_version: string;
  missing_context: boolean;
  missing_reason?: string;
  network_zone: NetworkZone;
  asset_criticality: number;
  current_alert_severity: number;
  host_cpu_utilization: number;
  high_interaction_approved: boolean;
  min_confidence_threshold: number;
  decoys: DecoyDefinition[];
}

export interface BehaviourProfile {
  stage: BehaviourStage;
  confidence: number;
  evidence: string[];
  primary_service: string;
  profiler_mode: ProfilerMode;
  stage_probabilities?: Record<BehaviourStage, number>;
}

export interface SelectionWeights {
  w1: number;
  w2: number;
  w3: number;
  w4: number;
}

export interface ScoreBreakdown {
  B: number;
  C: number;
  T: number;
  K: number;
}

export interface CandidateEvaluation {
  decoy_id: string;
  name: string;
  tier: DecoyTier;
  score: number;
  breakdown: ScoreBreakdown;
}

export interface RejectedCandidate {
  decoy_id: string;
  name: string;
  reason: string;
  gate: 'allowlist' | 'health' | 'scope_gate' | 'cpu_cap';
}

export interface SelectionDecision {
  selected_decoy: string;
  fallback_used: boolean;
  fallback_reason?: string;
  execution_mode: ExecutionMode;
  policy_version: string;
  weights: SelectionWeights;
  behaviour_profile: BehaviourProfile;
  context_version: string;
  missing_context: boolean;
  candidates_ranked: CandidateEvaluation[];
  rejected_candidates: RejectedCandidate[];
  rationale: string;
  decision_latency_ms: number;
}

export interface DecisionRecord extends SelectionDecision {
  decision_id: string;
  logged_at: string;
  session_id: string;
  prev_hash: string;
  record_hash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  total_records: number;
  broken_at_index: number | null;
  broken_decision_id: string | null;
  checked_at: string;
}

export interface PolicyConfig {
  weights: SelectionWeights;
  normalize_weights: boolean;
  execution_mode: ExecutionMode;
  profiler_mode: ProfilerMode;
  sessionization_mode: SessionizationMode;
  inactivity_timeout_minutes: number;
}

export interface EvaluationScenario {
  id: string;
  name: string;
  split: 'validation' | 'held_out';
  expected_stage: BehaviourStage;
  expected_decoy: string;
  features: SessionFeatures;
  context_override: Partial<Pick<ContextSnapshot, 'network_zone' | 'asset_criticality' | 'current_alert_severity' | 'host_cpu_utilization' | 'high_interaction_approved' | 'missing_context'>> & {
    unhealthy_decoys?: string[];
  };
  rubric_note: string;
}

export interface PerClassMetrics {
  stage: BehaviourStage;
  support: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface PolicyEvaluationSummary {
  policy: string;
  label: string;
  correct_count: number;
  total_count: number;
  selection_accuracy_pct: number;
  macro_f1_pct: number | null;
  false_positive_rate_pct: number | null;
  false_selection_rate_pct: number;
  median_latency_ms: number;
  p95_latency_ms: number;
  containment_violations: number;
  fallback_rate_pct: number;
}

export interface ScenarioPredictionRow {
  scenario_id: string;
  scenario_name: string;
  expected_stage: BehaviourStage;
  predicted_stage: BehaviourStage;
  expected_decoy: string;
  predictions: Record<string, string>;
}

export interface EvaluationReport {
  generated_at: string;
  split: 'held_out' | 'all';
  profiler_mode: ProfilerMode;
  weights: SelectionWeights;
  trials_per_scenario: number;
  summaries: PolicyEvaluationSummary[];
  per_class_metrics: PerClassMetrics[];
  confusion_matrix: {
    labels: BehaviourStage[];
    matrix: number[][];
  };
  scenario_rows: ScenarioPredictionRow[];
}

export interface LabStateSummary {
  total_events: number;
  suspicious_events: number;
  risk_score: number;
  threat_level: 'Low' | 'Moderate' | 'High' | 'Critical';
  honeypot_interactions_count: number;
  total_sessions: number;
  total_decisions: number;
  quarantined_count: number;
  duplicate_count: number;
  avg_latency_ms: number;
  missing_context_fallbacks: number;
  containment_violations: number;
  chain_verification: AuditChainVerification;
}

export interface MonitoredWebsite {
  id: string;
  name: string;
  domain: string;
  environment: 'production_demo' | 'staging' | 'lab';
  status: 'online' | 'offline';
  monitoring_enabled: boolean;
  health: 'healthy' | 'warning' | 'degraded';
  last_event_at: string | null;
  event_sources: {
    web_middleware: boolean;
    auth_logs: boolean;
    api_gateway: boolean;
    decoy_telemetry: boolean;
  };
  assigned_decoys: string[];
  integration_key: string;
  total_events_collected: number;
  suspicious_events_collected: number;
  created_at: string;
}

export interface AegisUserPublic {
  id: string;
  name: string;
  email: string;
  role: 'employee' | 'customer' | 'admin';
  department: string;
  created_at: string;
}

export interface AegisDemoRecord {
  id: string;
  title: string;
  category: 'project' | 'compliance' | 'invoice' | 'operations';
  owner_email: string;
  classification: 'public' | 'internal' | 'restricted';
  status: 'active' | 'pending_review' | 'archived';
  updated_at: string;
  summary: string;
}

export interface AegisInquiry {
  id: string;
  name: string;
  email: string;
  company: string;
  message: string;
  submitted_at: string;
}

export interface SecurityAlert {
  id: string;
  website_id: string;
  website_name: string;
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  stage: BehaviourStage;
  source_pseudonym: string;
  path: string;
  created_at: string;
  status: 'open' | 'acknowledged';
  recommended_decoy: string;
}

export interface DecoyInteraction {
  id: string;
  website_id: string;
  website_name: string;
  decoy_id: string;
  decoy_name: string;
  trap_path: string;
  action: string;
  payload_summary: string;
  source_pseudonym: string;
  timestamp: string;
}

export interface SelfAuditCheck {
  id: string;
  name: string;
  category: 'decoy_health' | 'config_consistency' | 'event_delivery' | 'detection_accuracy';
  status: 'pass' | 'fail' | 'warning';
  detail: string;
  checked_at: string;
}

export interface SelfAuditReport {
  run_id: string;
  checked_at: string;
  overall_status: 'pass' | 'attention_required';
  passed_count: number;
  total_count: number;
  checks: SelfAuditCheck[];
}

export interface TrafficTimelinePoint {
  label: string;
  normal: number;
  suspicious: number;
}
