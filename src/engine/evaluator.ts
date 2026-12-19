import type {
  BehaviourStage,
  ContextSnapshot,
  EvaluationReport,
  EvaluationScenario,
  PerClassMetrics,
  PolicyEvaluationSummary,
  ProfilerMode,
  ScenarioPredictionRow,
  SelectionWeights,
} from '../types/deception.ts';
import { profileBehaviour } from './behaviourProfiler.ts';
import { createDefaultContext } from './contextRegistry.ts';
import { selectHoneypot } from './selectionPolicy.ts';

// Independently authored Scenario-to-Decoy Suitability Rubric (Section 6.6)
// Includes both validation scenarios (for weight tuning) and held-out test scenarios.
export const BENCHMARK_SCENARIOS: EvaluationScenario[] = [
  {
    id: 'val-01',
    name: 'Validation: Multi-Port Sweep in DMZ',
    split: 'validation',
    expected_stage: 'reconnaissance',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 16,
      unique_services: 3,
      connection_rate_per_min: 32,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 3,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 30,
      primary_service: 'port_sweep',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.5,
      current_alert_severity: 0.4,
      host_cpu_utilization: 0.28,
      high_interaction_approved: false,
    },
    rubric_note: 'Multi-port sweep should route to low-cost OpenCanary trap.',
  },
  {
    id: 'val-02',
    name: 'Validation: SSH Dictionary Attack',
    split: 'validation',
    expected_stage: 'credential_probing',
    expected_decoy: 'cowrie_ssh',
    features: {
      event_count: 14,
      unique_services: 1,
      connection_rate_per_min: 22,
      auth_attempts: 12,
      auth_failure_ratio: 1.0,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 38,
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.85,
      current_alert_severity: 0.75,
      host_cpu_utilization: 0.35,
      high_interaction_approved: false,
    },
    rubric_note: 'SSH auth probing on critical DMZ asset belongs in Cowrie SSH.',
  },
  {
    id: 'val-03',
    name: 'Validation: HTTP API SQLi Probe',
    split: 'validation',
    expected_stage: 'exploitation',
    expected_decoy: 'vuln_web_api',
    features: {
      event_count: 9,
      unique_services: 1,
      connection_rate_per_min: 14,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 4,
      exploit_pattern_count: 2,
      command_family_count: 0,
      session_duration_sec: 39,
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.88,
      current_alert_severity: 0.8,
      host_cpu_utilization: 0.32,
      high_interaction_approved: false,
    },
    rubric_note: 'Exploit payload indicators against HTTP API belong in vuln_web_api.',
  },
  {
    id: 'val-04',
    name: 'Validation: Benign Polling Baseline',
    split: 'validation',
    expected_stage: 'benign',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 3,
      unique_services: 1,
      connection_rate_per_min: 2,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 60,
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.35,
      current_alert_severity: 0.2,
      host_cpu_utilization: 0.22,
      high_interaction_approved: false,
    },
    rubric_note: 'Low-rate benign polling must not escalate to medium/high decoys.',
  },
  // Held-out evaluation suite (10 distinct scenarios)
  {
    id: 'test-01',
    name: 'Port Sweep Recon in DMZ',
    split: 'held_out',
    expected_stage: 'reconnaissance',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 20,
      unique_services: 3,
      connection_rate_per_min: 40,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 2,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 30,
      primary_service: 'port_sweep',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.5,
      current_alert_severity: 0.45,
      host_cpu_utilization: 0.3,
      high_interaction_approved: false,
    },
    rubric_note: 'Recon sweep across ports should use lightweight OpenCanary.',
  },
  {
    id: 'test-02',
    name: 'SSH Brute Force on Critical DMZ',
    split: 'held_out',
    expected_stage: 'credential_probing',
    expected_decoy: 'cowrie_ssh',
    features: {
      event_count: 18,
      unique_services: 1,
      connection_rate_per_min: 30,
      auth_attempts: 15,
      auth_failure_ratio: 1.0,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 36,
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.9,
      current_alert_severity: 0.85,
      host_cpu_utilization: 0.35,
      high_interaction_approved: false,
    },
    rubric_note: 'Sustained SSH auth probing requires medium-interaction Cowrie.',
  },
  {
    id: 'test-03',
    name: 'SQLi + Path Traversal on Web API',
    split: 'held_out',
    expected_stage: 'exploitation',
    expected_decoy: 'vuln_web_api',
    features: {
      event_count: 10,
      unique_services: 1,
      connection_rate_per_min: 12,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 4,
      exploit_pattern_count: 3,
      command_family_count: 0,
      session_duration_sec: 50,
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.85,
      current_alert_severity: 0.82,
      host_cpu_utilization: 0.4,
      high_interaction_approved: false,
    },
    rubric_note: 'Exploit patterns on API paths require Vulnerable Web API decoy.',
  },
  {
    id: 'test-04',
    name: 'Post-Compromise Shell (Scope Gate Off)',
    split: 'held_out',
    expected_stage: 'post_compromise',
    expected_decoy: 'cowrie_ssh',
    features: {
      event_count: 14,
      unique_services: 1,
      connection_rate_per_min: 8,
      auth_attempts: 2,
      auth_failure_ratio: 0.5,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 3,
      session_duration_sec: 105,
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.9,
      current_alert_severity: 0.9,
      host_cpu_utilization: 0.45,
      high_interaction_approved: false,
    },
    rubric_note: 'High-interaction VM is gated off; must safely fall back to Cowrie SSH.',
  },
  {
    id: 'test-05',
    name: 'Post-Compromise Shell (Research Lab Gate On)',
    split: 'held_out',
    expected_stage: 'post_compromise',
    expected_decoy: 'isolated_kvm_vm',
    features: {
      event_count: 18,
      unique_services: 1,
      connection_rate_per_min: 10,
      auth_attempts: 1,
      auth_failure_ratio: 0.0,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 4,
      session_duration_sec: 108,
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'research_lab',
      asset_criticality: 0.95,
      current_alert_severity: 0.92,
      host_cpu_utilization: 0.35,
      high_interaction_approved: true,
    },
    rubric_note: 'When Scope Gate is approved in research_lab, deep post-compromise routes to KVM VM.',
  },
  {
    id: 'test-06',
    name: 'Benign Admin Health Check Polling',
    split: 'held_out',
    expected_stage: 'benign',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 3,
      unique_services: 1,
      connection_rate_per_min: 2,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 90,
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.4,
      current_alert_severity: 0.25,
      host_cpu_utilization: 0.25,
      high_interaction_approved: false,
    },
    rubric_note: 'Benign HTTP health checks must stay on minimal-cost OpenCanary (tests false-selection).',
  },
  {
    id: 'test-07',
    name: 'HTTP Credential Stuffing Burst',
    split: 'held_out',
    expected_stage: 'credential_probing',
    expected_decoy: 'vuln_web_api',
    features: {
      event_count: 12,
      unique_services: 1,
      connection_rate_per_min: 24,
      auth_attempts: 10,
      auth_failure_ratio: 0.9,
      request_path_diversity: 2,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 30,
      primary_service: 'http_api',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.85,
      current_alert_severity: 0.78,
      host_cpu_utilization: 0.38,
      high_interaction_approved: false,
    },
    rubric_note: 'Context primary_service=http_api differentiates HTTP auth probing from SSH Cowrie.',
  },
  {
    id: 'test-08',
    name: 'Noisy Rapid Path Enumeration on HTTP',
    split: 'held_out',
    expected_stage: 'reconnaissance',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 24,
      unique_services: 1,
      connection_rate_per_min: 48,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 7,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 30,
      primary_service: 'http',
    },
    context_override: {
      network_zone: 'dmz',
      asset_criticality: 0.5,
      current_alert_severity: 0.45,
      host_cpu_utilization: 0.3,
      high_interaction_approved: false,
    },
    rubric_note: 'Directory brute-forcing without exploit hits is recon -> lightweight OpenCanary.',
  },
  {
    id: 'test-09',
    name: 'High CPU Saturation Shedding (90% Load)',
    split: 'held_out',
    expected_stage: 'post_compromise',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 15,
      unique_services: 1,
      connection_rate_per_min: 10,
      auth_attempts: 1,
      auth_failure_ratio: 0.0,
      request_path_diversity: 1,
      exploit_pattern_count: 0,
      command_family_count: 3,
      session_duration_sec: 90,
      primary_service: 'ssh',
    },
    context_override: {
      network_zone: 'research_lab',
      asset_criticality: 0.9,
      current_alert_severity: 0.9,
      host_cpu_utilization: 0.91,
      high_interaction_approved: true,
    },
    rubric_note: 'Under >85% CPU load, safety gate sheds medium/high decoys to low-footprint OpenCanary.',
  },
  {
    id: 'test-10',
    name: 'Missing Context Safe Fallback',
    split: 'held_out',
    expected_stage: 'exploitation',
    expected_decoy: 'opencanary_low',
    features: {
      event_count: 8,
      unique_services: 1,
      connection_rate_per_min: 12,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 3,
      exploit_pattern_count: 2,
      command_family_count: 0,
      session_duration_sec: 40,
      primary_service: 'http_api',
    },
    context_override: {
      missing_context: true,
    },
    rubric_note: 'When context registry fails/is missing, policy must fall back to opencanary_low.',
  },
];

const ALL_STAGES: BehaviourStage[] = [
  'reconnaissance',
  'credential_probing',
  'exploitation',
  'post_compromise',
  'benign',
  'unknown',
];

function percentile(sortedValues: number[], p: number): number {
  if (!sortedValues.length) return 0;
  const idx = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedValues.length) - 1),
  );
  return Number(sortedValues[idx].toFixed(3));
}

function buildContextForScenario(sc: EvaluationScenario): ContextSnapshot {
  const ctx = createDefaultContext();
  if (sc.context_override.network_zone) ctx.network_zone = sc.context_override.network_zone;
  if (sc.context_override.asset_criticality !== undefined) {
    ctx.asset_criticality = sc.context_override.asset_criticality;
  }
  if (sc.context_override.current_alert_severity !== undefined) {
    ctx.current_alert_severity = sc.context_override.current_alert_severity;
  }
  if (sc.context_override.host_cpu_utilization !== undefined) {
    ctx.host_cpu_utilization = sc.context_override.host_cpu_utilization;
  }
  if (sc.context_override.high_interaction_approved !== undefined) {
    ctx.high_interaction_approved = sc.context_override.high_interaction_approved;
  }
  if (sc.context_override.missing_context) {
    ctx.missing_context = true;
    ctx.missing_reason = 'Scenario-injected missing context fault';
  }
  if (sc.context_override.unhealthy_decoys?.length) {
    ctx.decoys = ctx.decoys.map((d) =>
      sc.context_override.unhealthy_decoys?.includes(d.id) ? { ...d, healthy: false } : d,
    );
  }
  return ctx;
}

function evaluateSinglePolicyOnScenario(
  policyKey: string,
  sc: EvaluationScenario,
  profilerMode: ProfilerMode,
  proposedWeights: SelectionWeights,
): {
  decoy: string;
  latencyMs: number;
  fallbackUsed: boolean;
  containmentViolation: boolean;
  predictedStage: BehaviourStage;
} {
  const ctx = buildContextForScenario(sc);
  const profile = profileBehaviour(sc.features, profilerMode);

  if (policyKey === 'B1_Static') {
    const start = process.hrtime.bigint();
    const decoy = 'opencanary_low';
    const lat = Number((Number(process.hrtime.bigint() - start) / 1_000_000).toFixed(3));
    return {
      decoy,
      latencyMs: Math.max(lat, 0.004),
      fallbackUsed: false,
      containmentViolation: false,
      predictedStage: 'unknown',
    };
  }

  if (policyKey === 'B2_Simple_Rules') {
    const start = process.hrtime.bigint();
    const svc = sc.features.primary_service;
    // Naive service lookup ignores context CPU caps, missing context, and high-interaction gates
    const decoy = svc === 'ssh' ? 'cowrie_ssh' : svc === 'http_api' ? 'vuln_web_api' : 'opencanary_low';
    const lat = Number((Number(process.hrtime.bigint() - start) / 1_000_000).toFixed(3));
    const cpuViolation =
      (decoy === 'cowrie_ssh' || decoy === 'vuln_web_api') &&
      (ctx.host_cpu_utilization > 0.85 || ctx.missing_context);
    return {
      decoy,
      latencyMs: Math.max(lat, 0.008),
      fallbackUsed: false,
      containmentViolation: cpuViolation,
      predictedStage: profile.stage,
    };
  }

  if (policyKey === 'B3_Behaviour_Only') {
    const res = selectHoneypot(profile, ctx, {
      weights: { w1: 0.55, w2: 0.0, w3: 0.25, w4: 0.2 },
    });
    return {
      decoy: res.selected_decoy,
      latencyMs: res.decision_latency_ms,
      fallbackUsed: res.fallback_used,
      containmentViolation: false,
      predictedStage: profile.stage,
    };
  }

  if (policyKey === 'B4_Context_Only') {
    const res = selectHoneypot(profile, ctx, {
      weights: { w1: 0.0, w2: 0.55, w3: 0.25, w4: 0.2 },
    });
    return {
      decoy: res.selected_decoy,
      latencyMs: res.decision_latency_ms,
      fallbackUsed: res.fallback_used,
      containmentViolation: false,
      predictedStage: profile.stage,
    };
  }

  // P_Proposed_Context_Aware
  const res = selectHoneypot(profile, ctx, {
    weights: proposedWeights,
  });
  return {
    decoy: res.selected_decoy,
    latencyMs: res.decision_latency_ms,
    fallbackUsed: res.fallback_used,
    containmentViolation: false,
    predictedStage: profile.stage,
  };
}

export function runEvaluationSuite(options?: {
  split?: 'held_out' | 'all';
  profilerMode?: ProfilerMode;
  weights?: SelectionWeights;
  trialsPerScenario?: number;
}): EvaluationReport {
  const split = options?.split ?? 'held_out';
  const profilerMode = options?.profilerMode ?? 'rule_engine_v1';
  const weights = options?.weights ?? { w1: 0.4, w2: 0.3, w3: 0.2, w4: 0.1 };
  const trials = Math.max(1, Math.min(20, options?.trialsPerScenario ?? 5));

  const scenarios =
    split === 'all'
      ? BENCHMARK_SCENARIOS
      : BENCHMARK_SCENARIOS.filter((s) => s.split === 'held_out');

  const policies = [
    { key: 'B1_Static', label: 'B1 — Static Assignment' },
    { key: 'B2_Simple_Rules', label: 'B2 — Simple Service Rules' },
    { key: 'B3_Behaviour_Only', label: 'B3 — Behaviour-Only (w2=0)' },
    { key: 'B4_Context_Only', label: 'B4 — Context-Only (w1=0)' },
    { key: 'P_Proposed_Context_Aware', label: 'P — Proposed Context-Aware' },
  ];

  // Confusion matrix & per-class metrics for behaviour profiler across scenarios
  const stageIdx = new Map<BehaviourStage, number>(ALL_STAGES.map((s, i) => [s, i]));
  const matrix: number[][] = ALL_STAGES.map(() => ALL_STAGES.map(() => 0));
  const scenarioPredictions: ScenarioPredictionRow[] = [];

  for (const sc of scenarios) {
    const profile = profileBehaviour(sc.features, profilerMode);
    const rIdx = stageIdx.get(sc.expected_stage)!;
    const cIdx = stageIdx.get(profile.stage)!;
    matrix[rIdx][cIdx] += 1;
    scenarioPredictions.push({
      scenario_id: sc.id,
      scenario_name: sc.name,
      expected_stage: sc.expected_stage,
      predicted_stage: profile.stage,
      expected_decoy: sc.expected_decoy,
      predictions: {},
    });
  }

  const perClassMetrics: PerClassMetrics[] = [];
  let f1Sum = 0;
  let activeClassCount = 0;
  let benignTotal = 0;
  let benignFp = 0;

  for (let i = 0; i < ALL_STAGES.length; i += 1) {
    const stage = ALL_STAGES[i];
    const tp = matrix[i][i];
    const fn = matrix[i].reduce((acc, v, col) => (col === i ? acc : acc + v), 0);
    const fp = matrix.reduce((acc, row, r) => (r === i ? acc : acc + row[i]), 0);
    const support = tp + fn;

    if (stage === 'benign') {
      benignTotal = support;
      benignFp = fn; // benign scenarios misclassified as non-benign
    }

    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

    if (support > 0) {
      f1Sum += f1;
      activeClassCount += 1;
    }

    perClassMetrics.push({
      stage,
      support,
      precision: Number((precision * 100).toFixed(1)),
      recall: Number((recall * 100).toFixed(1)),
      f1: Number((f1 * 100).toFixed(1)),
    });
  }

  const macroF1 = activeClassCount > 0 ? Number(((f1Sum / activeClassCount) * 100).toFixed(1)) : 0;
  const fpr = benignTotal > 0 ? Number(((benignFp / benignTotal) * 100).toFixed(1)) : 0;

  const summaries: PolicyEvaluationSummary[] = policies.map((pol) => {
    let correct = 0;
    let fallbacks = 0;
    let violations = 0;
    const latencies: number[] = [];

    for (let sIdx = 0; sIdx < scenarios.length; sIdx += 1) {
      const sc = scenarios[sIdx];
      let chosenForRow = '';
      for (let t = 0; t < trials; t += 1) {
        const res = evaluateSinglePolicyOnScenario(pol.key, sc, profilerMode, weights);
        latencies.push(res.latencyMs);
        if (t === 0) {
          chosenForRow = res.decoy;
          if (res.decoy === sc.expected_decoy) correct += 1;
          if (res.fallbackUsed) fallbacks += 1;
          if (res.containmentViolation) violations += 1;
        }
      }
      scenarioPredictions[sIdx].predictions[pol.key] = chosenForRow;
    }

    const sortedLat = [...latencies].sort((a, b) => a - b);
    const total = scenarios.length;
    const acc = Number(((correct / total) * 100).toFixed(1));
    const fsr = Number((100 - acc).toFixed(1));

    return {
      policy: pol.key,
      label: pol.label,
      correct_count: correct,
      total_count: total,
      selection_accuracy_pct: acc,
      macro_f1_pct: pol.key === 'B1_Static' ? null : macroF1,
      false_positive_rate_pct: pol.key === 'B1_Static' ? null : fpr,
      false_selection_rate_pct: fsr,
      median_latency_ms: percentile(sortedLat, 50),
      p95_latency_ms: percentile(sortedLat, 95),
      containment_violations: violations,
      fallback_rate_pct: Number(((fallbacks / total) * 100).toFixed(1)),
    };
  });

  return {
    generated_at: new Date().toISOString(),
    split,
    profiler_mode: profilerMode,
    weights,
    trials_per_scenario: trials,
    summaries,
    per_class_metrics: perClassMetrics,
    confusion_matrix: {
      labels: ALL_STAGES,
      matrix,
    },
    scenario_rows: scenarioPredictions,
  };
}

export function evaluationToCsv(report: EvaluationReport): string {
  const headers = [
    'Policy',
    'Correct',
    'Total',
    'Selection_Accuracy_Pct',
    'Macro_F1_Pct',
    'False_Positive_Rate_Pct',
    'False_Selection_Rate_Pct',
    'Median_Latency_ms',
    'P95_Latency_ms',
    'Containment_Violations',
    'Fallback_Rate_Pct',
  ];
  const lines = [headers.join(',')];
  for (const row of report.summaries) {
    lines.push(
      [
        row.policy,
        row.correct_count,
        row.total_count,
        row.selection_accuracy_pct,
        row.macro_f1_pct ?? 'N/A',
        row.false_positive_rate_pct ?? 'N/A',
        row.false_selection_rate_pct,
        row.median_latency_ms,
        row.p95_latency_ms,
        row.containment_violations,
        row.fallback_rate_pct,
      ].join(','),
    );
  }
  return lines.join('\n');
}
