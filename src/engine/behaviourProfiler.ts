import type {
  BehaviourProfile,
  BehaviourStage,
  ProfilerMode,
  SessionFeatures,
} from '../types/deception.ts';

export function profileBehaviourRules(features: SessionFeatures): BehaviourProfile {
  const evidence: string[] = [];

  if (features.event_count === 0) {
    return {
      stage: 'unknown',
      confidence: 0.2,
      evidence: ['No events available in session window'],
      primary_service: 'unknown',
      profiler_mode: 'rule_engine_v1',
    };
  }

  // 1. Post-compromise-like interaction (deeper command families)
  if (features.command_family_count >= 2) {
    evidence.push(`Observed ${features.command_family_count} distinct shell command families`);
    return {
      stage: 'post_compromise',
      confidence: features.command_family_count >= 3 ? 0.94 : 0.88,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
    };
  }

  // 2. Exploitation indicators (SQLi, XSS, path traversal, command injection patterns)
  if (features.exploit_pattern_count >= 1) {
    evidence.push(`Detected ${features.exploit_pattern_count} exploit-like payload pattern(s)`);
    return {
      stage: 'exploitation',
      confidence: features.exploit_pattern_count >= 2 ? 0.92 : 0.78,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
    };
  }

  // 3. Credential probing (repeated authentication failures)
  const failRatio = features.auth_failure_ratio ?? 0;
  if (features.auth_attempts >= 3 && failRatio >= 0.65) {
    evidence.push(
      `High authentication failure ratio (${Math.round(failRatio * 100)}%) across ${features.auth_attempts} attempts`,
    );
    return {
      stage: 'credential_probing',
      confidence: features.auth_attempts >= 8 ? 0.91 : 0.84,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
    };
  }

  // 4. Reconnaissance (multi-service sweep or broad path enumeration / burst rate)
  if (
    features.unique_services >= 2 ||
    features.request_path_diversity >= 4 ||
    features.connection_rate_per_min >= 15
  ) {
    evidence.push(
      `Broad probing: ${features.unique_services} service(s), ${features.request_path_diversity} distinct path(s), ${features.connection_rate_per_min} req/min`,
    );
    return {
      stage: 'reconnaissance',
      confidence: features.unique_services >= 2 ? 0.86 : 0.79,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
    };
  }

  // 5. Benign administrative / health polling baseline
  if (
    features.auth_attempts === 0 &&
    features.exploit_pattern_count === 0 &&
    features.command_family_count === 0 &&
    features.connection_rate_per_min <= 8 &&
    features.request_path_diversity <= 2
  ) {
    evidence.push('Low-rate normal requests with zero authentication failures or exploit patterns');
    return {
      stage: 'benign',
      confidence: 0.82,
      evidence,
      primary_service: features.primary_service,
      profiler_mode: 'rule_engine_v1',
    };
  }

  // 6. Explicit Unknown / Ambiguous Category
  return {
    stage: 'unknown',
    confidence: 0.44,
    evidence: [
      `Ambiguous activity (${features.event_count} events, ${features.auth_attempts} auth, ${features.connection_rate_per_min} req/min) below stage thresholds`,
    ],
    primary_service: features.primary_service,
    profiler_mode: 'rule_engine_v1',
  };
}

export function profileBehaviourStatistical(features: SessionFeatures): BehaviourProfile {
  if (features.event_count === 0) {
    return {
      stage: 'unknown',
      confidence: 0.2,
      evidence: ['Empty feature vector'],
      primary_service: 'unknown',
      profiler_mode: 'statistical_scorer_v1',
    };
  }

  const failRatio = features.auth_failure_ratio ?? 0;
  // Calibrated log-odds linear scoring model across the 5 active stages
  const logits: Record<Exclude<BehaviourStage, 'unknown'>, number> = {
    post_compromise:
      -2.4 +
      features.command_family_count * 1.95 +
      (features.primary_service === 'ssh' ? 0.6 : 0) +
      Math.min(features.event_count, 20) * 0.04,
    exploitation:
      -2.2 +
      features.exploit_pattern_count * 2.1 +
      features.request_path_diversity * 0.28 +
      (features.primary_service === 'http_api' ? 0.45 : 0),
    credential_probing:
      -2.3 +
      Math.min(features.auth_attempts, 15) * 0.32 +
      failRatio * 2.4 -
      features.exploit_pattern_count * 0.6,
    reconnaissance:
      -1.8 +
      features.unique_services * 1.15 +
      features.request_path_diversity * 0.45 +
      Math.min(features.connection_rate_per_min, 45) * 0.065 -
      features.exploit_pattern_count * 0.8 -
      features.auth_attempts * 0.15,
    benign:
      1.6 -
      features.exploit_pattern_count * 2.5 -
      features.command_family_count * 2.5 -
      features.auth_attempts * 0.85 -
      Math.max(features.unique_services - 1, 0) * 1.2 -
      Math.max(features.connection_rate_per_min - 8, 0) * 0.14 -
      Math.max(features.request_path_diversity - 2, 0) * 0.55,
  };

  const entries = Object.entries(logits) as Array<[Exclude<BehaviourStage, 'unknown'>, number]>;
  const maxLogit = Math.max(...entries.map(([, v]) => v));
  const exps = entries.map(([k, v]) => [k, Math.exp(v - maxLogit)] as const);
  const sumExp = exps.reduce((acc, [, v]) => acc + v, 0);

  const probs: Record<BehaviourStage, number> = {
    reconnaissance: 0,
    credential_probing: 0,
    exploitation: 0,
    post_compromise: 0,
    benign: 0,
    unknown: 0,
  };

  let bestStage: Exclude<BehaviourStage, 'unknown'> = 'benign';
  let bestProb = 0;
  for (const [k, expVal] of exps) {
    const p = Number((expVal / sumExp).toFixed(4));
    probs[k] = p;
    if (p > bestProb) {
      bestProb = p;
      bestStage = k;
    }
  }

  // Abstain to unknown if top probability is weak (< 0.48)
  if (bestProb < 0.48) {
    probs.unknown = Number((1 - bestProb).toFixed(4));
    return {
      stage: 'unknown',
      confidence: Number(bestProb.toFixed(3)),
      evidence: [
        `Statistical model abstained: top posterior ${bestStage} (${(bestProb * 100).toFixed(1)}%) below 48% confidence threshold`,
      ],
      primary_service: features.primary_service,
      profiler_mode: 'statistical_scorer_v1',
      stage_probabilities: probs,
    };
  }

  return {
    stage: bestStage,
    confidence: Number(bestProb.toFixed(3)),
    evidence: [
      `Statistical posterior P(${bestStage}) = ${(bestProb * 100).toFixed(1)}% from ${features.event_count} events (${features.unique_services} svc, ${features.auth_attempts} auth, ${features.exploit_pattern_count} exploit hits, ${features.command_family_count} cmd families)`,
    ],
    primary_service: features.primary_service,
    profiler_mode: 'statistical_scorer_v1',
    stage_probabilities: probs,
  };
}

export function profileBehaviour(
  features: SessionFeatures,
  mode: ProfilerMode = 'rule_engine_v1',
): BehaviourProfile {
  if (mode === 'statistical_scorer_v1') {
    return profileBehaviourStatistical(features);
  }
  return profileBehaviourRules(features);
}
