import type { NormalizedEvent, SessionFeatures } from '../types/deception.ts';

export function extractSessionFeatures(events: NormalizedEvent[]): SessionFeatures {
  if (!events.length) {
    return {
      event_count: 0,
      unique_services: 0,
      connection_rate_per_min: 0,
      auth_attempts: 0,
      auth_failure_ratio: null,
      request_path_diversity: 0,
      exploit_pattern_count: 0,
      command_family_count: 0,
      session_duration_sec: 0,
      primary_service: 'unknown',
    };
  }

  const timestamps = events.map((e) => Date.parse(e.event_time)).filter((t) => !Number.isNaN(t));
  const minTs = timestamps.length ? Math.min(...timestamps) : 0;
  const maxTs = timestamps.length ? Math.max(...timestamps) : 0;
  const rawDurationSec = Math.max((maxTs - minTs) / 1000, 0);
  // Prevent divide-by-zero for instantaneous burst events while reporting honest duration
  const effectiveDurationMin = Math.max(rawDurationSec / 60, 0.25);

  const services = new Set<string>();
  const paths = new Set<string>();
  const cmdFamilies = new Set<string>();
  const serviceCounts: Record<string, number> = {};

  let authAttempts = 0;
  let authFailures = 0;
  let exploitHits = 0;

  for (const ev of events) {
    services.add(ev.target_service);
    serviceCounts[ev.target_service] = (serviceCounts[ev.target_service] || 0) + 1;

    paths.add(ev.features.path || '/');
    if (ev.features.command_family && ev.features.command_family !== 'none') {
      cmdFamilies.add(ev.features.command_family);
    }
    if (ev.features.auth_outcome === 'failed' || ev.features.auth_outcome === 'success') {
      authAttempts += 1;
      if (ev.features.auth_outcome === 'failed') {
        authFailures += 1;
      }
    }
    if (ev.features.exploit_indicator) {
      exploitHits += 1;
    }
  }

  let primaryService = 'unknown';
  let maxCount = -1;
  for (const [svc, count] of Object.entries(serviceCounts)) {
    if (count > maxCount) {
      maxCount = count;
      primaryService = svc;
    }
  }

  return {
    event_count: events.length,
    unique_services: services.size,
    connection_rate_per_min: Number((events.length / effectiveDurationMin).toFixed(2)),
    auth_attempts: authAttempts,
    auth_failure_ratio: authAttempts > 0 ? Number((authFailures / authAttempts).toFixed(3)) : null,
    request_path_diversity: paths.size,
    exploit_pattern_count: exploitHits,
    command_family_count: cmdFamilies.size,
    session_duration_sec: Number(rawDurationSec.toFixed(2)),
    primary_service: primaryService,
  };
}
