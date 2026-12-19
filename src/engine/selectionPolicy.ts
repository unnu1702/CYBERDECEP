import type {
  BehaviourProfile,
  BehaviourStage,
  CandidateEvaluation,
  ContextSnapshot,
  DecoyDefinition,
  ExecutionMode,
  RejectedCandidate,
  SelectionDecision,
  SelectionWeights,
} from '../types/deception.ts';
import { resolveEffectiveContext } from './contextRegistry.ts';

export const POLICY_VERSION = '2026.2-context-aware';

export const BEHAVIOUR_FIT_MATRIX: Record<string, Record<BehaviourStage, number>> = {
  opencanary_low: {
    reconnaissance: 0.92,
    credential_probing: 0.45,
    exploitation: 0.25,
    post_compromise: 0.15,
    benign: 0.88,
    unknown: 0.72,
  },
  cowrie_ssh: {
    reconnaissance: 0.4,
    credential_probing: 0.95,
    exploitation: 0.55,
    post_compromise: 0.9,
    benign: 0.28,
    unknown: 0.48,
  },
  vuln_web_api: {
    reconnaissance: 0.5,
    credential_probing: 0.62,
    exploitation: 0.95,
    post_compromise: 0.45,
    benign: 0.34,
    unknown: 0.5,
  },
  isolated_kvm_vm: {
    reconnaissance: 0.2,
    credential_probing: 0.6,
    exploitation: 0.82,
    post_compromise: 0.98,
    benign: 0.05,
    unknown: 0.25,
  },
};

export function normalizeWeights(weights: SelectionWeights): SelectionWeights {
  const sum = Math.abs(weights.w1) + Math.abs(weights.w2) + Math.abs(weights.w3) + Math.abs(weights.w4);
  if (sum <= 0) return { w1: 0.4, w2: 0.3, w3: 0.2, w4: 0.1 };
  return {
    w1: Number((weights.w1 / sum).toFixed(4)),
    w2: Number((weights.w2 / sum).toFixed(4)),
    w3: Number((weights.w3 / sum).toFixed(4)),
    w4: Number((weights.w4 / sum).toFixed(4)),
  };
}

export function computeContextRelevance(
  decoy: DecoyDefinition,
  profile: BehaviourProfile,
  context: ContextSnapshot,
): number {
  let score = 0;

  // 1. Zone match (0.35)
  if (decoy.zones.includes(context.network_zone)) {
    score += 0.35;
  }

  // 2. Targeted service match (0.35)
  if (decoy.services.includes(profile.primary_service)) {
    score += 0.35;
  }

  // 3. Asset criticality + alert severity alignment (0.30)
  const criticality = Math.max(0, Math.min(1, context.asset_criticality));
  const alertSeverity = Math.max(0, Math.min(1, context.current_alert_severity));
  const urgency = 0.6 * criticality + 0.4 * alertSeverity;

  if (profile.stage === 'benign') {
    score += decoy.tier === 'low' ? 0.3 : 0.05;
  } else if (decoy.tier === 'medium' || decoy.tier === 'high') {
    score += urgency >= 0.6 ? 0.3 : 0.14;
  } else {
    score += urgency < 0.6 ? 0.28 : 0.12;
  }

  return Number(Math.min(score, 1).toFixed(3));
}

export function selectHoneypot(
  profile: BehaviourProfile,
  configuredContext: ContextSnapshot,
  options?: {
    weights?: SelectionWeights;
    normalize?: boolean;
    executionMode?: ExecutionMode;
  },
): SelectionDecision {
  const startHr = process.hrtime.bigint();
  const effectiveContext = resolveEffectiveContext(configuredContext);
  const rawWeights = options?.weights ?? { w1: 0.4, w2: 0.3, w3: 0.2, w4: 0.1 };
  const weights = options?.normalize ? normalizeWeights(rawWeights) : rawWeights;
  const executionMode = options?.executionMode ?? 'recommendation_only';

  const evaluated: CandidateEvaluation[] = [];
  const rejected: RejectedCandidate[] = [];

  for (const decoy of effectiveContext.decoys) {
    // Safety Precedence: Gate before Scoring (§9.3 & §9.4)
    if (!decoy.allowlisted) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'allowlist',
        reason: 'Not on approved decoy allowlist',
      });
      continue;
    }

    if (!decoy.healthy) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'health',
        reason: 'Failed decoy health probe',
      });
      continue;
    }

    if (decoy.tier === 'high' && !effectiveContext.high_interaction_approved) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'scope_gate',
        reason: 'High-interaction option rejected by containment policy (Scope Gate 5.6)',
      });
      continue;
    }

    if (
      (decoy.tier === 'high' || decoy.tier === 'medium') &&
      effectiveContext.host_cpu_utilization > 0.85
    ) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'cpu_cap',
        reason: `Rejected due to host CPU saturation (${Math.round(effectiveContext.host_cpu_utilization * 100)}% > 85% cap)`,
      });
      continue;
    }

    if (decoy.tier === 'high' && effectiveContext.host_cpu_utilization > 0.75) {
      rejected.push({
        decoy_id: decoy.id,
        name: decoy.name,
        gate: 'cpu_cap',
        reason: `High-interaction decoy rejected under host CPU load (${Math.round(effectiveContext.host_cpu_utilization * 100)}% > 75% cap)`,
      });
      continue;
    }

    const bScore = BEHAVIOUR_FIT_MATRIX[decoy.id]?.[profile.stage] ?? 0.4;
    const cScore = computeContextRelevance(decoy, profile, effectiveContext);
    const tScore = Number(Math.max(0, Math.min(1, decoy.telemetry_value)).toFixed(3));
    const kScore = Number(Math.max(0, Math.min(1, decoy.cost_risk)).toFixed(3));

    const totalScore = Number(
      (
        weights.w1 * bScore +
        weights.w2 * cScore +
        weights.w3 * tScore -
        weights.w4 * kScore
      ).toFixed(4),
    );

    evaluated.push({
      decoy_id: decoy.id,
      name: decoy.name,
      tier: decoy.tier,
      score: totalScore,
      breakdown: {
        B: bScore,
        C: cScore,
        T: tScore,
        K: kScore,
      },
    });
  }

  evaluated.sort((a, b) => b.score - a.score);
  const elapsedNs = Number(process.hrtime.bigint() - startHr);
  const latencyMs = Number(Math.max(elapsedNs / 1_000_000, 0.005).toFixed(3));

  let selectedDecoy = 'opencanary_low';
  let fallbackUsed = false;
  let fallbackReason: string | undefined;
  let rationale = '';

  const minConf = effectiveContext.min_confidence_threshold ?? 0.5;

  if (effectiveContext.missing_context) {
    fallbackUsed = true;
    fallbackReason = effectiveContext.missing_reason || 'Context snapshot missing';
    selectedDecoy = evaluated[0]?.decoy_id || 'opencanary_low';
    rationale = `Fallback engaged (${fallbackReason}). Assigned ${selectedDecoy} safely with low containment cost.`;
  } else if (!evaluated.length) {
    fallbackUsed = true;
    fallbackReason = 'All candidates rejected by safety/health/resource gates';
    selectedDecoy = 'opencanary_low';
    rationale =
      'All candidates rejected by allowlist, health, or containment gates; fell back to safe low-interaction default (opencanary_low).';
  } else if (profile.stage === 'unknown' || profile.confidence < minConf) {
    // Low-confidence safety rule: avoid escalating to medium/high cost decoys when uncertain
    const lowTier = evaluated.find((c) => c.tier === 'low');
    if (lowTier) {
      selectedDecoy = lowTier.decoy_id;
      fallbackUsed = true;
      fallbackReason = `Profile confidence (${profile.confidence.toFixed(2)}) below threshold (${minConf.toFixed(2)}) or stage unknown`;
      rationale = `Profile classified as ${profile.stage} (conf=${profile.confidence.toFixed(2)} < ${minConf.toFixed(2)} threshold). Safe conservative assignment to ${lowTier.name} (S=${lowTier.score.toFixed(3)}).`;
    } else {
      const winner = evaluated[0];
      selectedDecoy = winner.decoy_id;
      rationale = `Profile classified as ${profile.stage} (conf=${profile.confidence.toFixed(2)}); ${winner.name} selected (S=${winner.score.toFixed(3)}).`;
    }
  } else {
    const winner = evaluated[0];
    selectedDecoy = winner.decoy_id;
    rationale = `Profile classified as ${profile.stage} (conf=${profile.confidence.toFixed(2)}); ${winner.name} selected (S=${winner.score.toFixed(3)}: B=${winner.breakdown.B}, C=${winner.breakdown.C}, T=${winner.breakdown.T}, K=${winner.breakdown.K}).`;
    if (rejected.length > 0) {
      rationale += ` Rejected ${rejected.length} candidate(s) via safety/resource gates.`;
    }
  }

  return {
    selected_decoy: selectedDecoy,
    fallback_used: fallbackUsed,
    fallback_reason: fallbackReason,
    execution_mode: executionMode,
    policy_version: POLICY_VERSION,
    weights,
    behaviour_profile: profile,
    context_version: effectiveContext.context_version,
    missing_context: effectiveContext.missing_context,
    candidates_ranked: evaluated,
    rejected_candidates: rejected,
    rationale,
    decision_latency_ms: latencyMs,
  };
}
