import type { ContextSnapshot, DecoyDefinition } from '../types/deception.ts';

export function createDefaultDecoys(): DecoyDefinition[] {
  const now = new Date().toISOString();
  return [
    {
      id: 'opencanary_low',
      name: 'OpenCanary Port Sweep Decoy',
      tier: 'low',
      services: ['port_sweep', 'ftp', 'http', 'ssh'],
      zones: ['dmz', 'internal', 'research_lab'],
      allowlisted: true,
      healthy: true,
      telemetry_value: 0.45,
      cost_risk: 0.1,
      last_health_check: now,
      port_binding: '127.0.0.1:2121,8888',
    },
    {
      id: 'cowrie_ssh',
      name: 'Cowrie SSH/Telnet Medium Decoy',
      tier: 'medium',
      services: ['ssh', 'telnet'],
      zones: ['dmz', 'internal'],
      allowlisted: true,
      healthy: true,
      telemetry_value: 0.8,
      cost_risk: 0.3,
      last_health_check: now,
      port_binding: '127.0.0.1:2222',
    },
    {
      id: 'vuln_web_api',
      name: 'Vulnerable Web API Container',
      tier: 'medium',
      services: ['http_api', 'http'],
      zones: ['dmz'],
      allowlisted: true,
      healthy: true,
      telemetry_value: 0.82,
      cost_risk: 0.35,
      last_health_check: now,
      port_binding: '127.0.0.1:8080',
    },
    {
      id: 'isolated_kvm_vm',
      name: 'Isolated High-Interaction KVM VM',
      tier: 'high',
      services: ['ssh', 'http_api', 'multi'],
      zones: ['research_lab'],
      allowlisted: true,
      healthy: true,
      telemetry_value: 0.96,
      cost_risk: 0.85,
      last_health_check: now,
      port_binding: 'isolated_bridge_only',
    },
  ];
}

export function createDefaultContext(): ContextSnapshot {
  return {
    context_version: '1.0.0',
    missing_context: false,
    network_zone: 'dmz',
    asset_criticality: 0.85,
    current_alert_severity: 0.7,
    host_cpu_utilization: 0.35,
    high_interaction_approved: false,
    min_confidence_threshold: 0.5,
    decoys: createDefaultDecoys(),
  };
}

export function getSafeFallbackContext(reason: string): ContextSnapshot {
  const now = new Date().toISOString();
  return {
    context_version: 'fallback-safe',
    missing_context: true,
    missing_reason: reason,
    network_zone: 'dmz',
    asset_criticality: 0.5,
    current_alert_severity: 0.5,
    host_cpu_utilization: 0.9,
    high_interaction_approved: false,
    min_confidence_threshold: 0.5,
    decoys: [
      {
        id: 'opencanary_low',
        name: 'OpenCanary Safe Fallback Decoy',
        tier: 'low',
        services: ['port_sweep', 'ssh', 'http_api', 'http', 'ftp'],
        zones: ['dmz'],
        allowlisted: true,
        healthy: true,
        telemetry_value: 0.45,
        cost_risk: 0.1,
        last_health_check: now,
        port_binding: '127.0.0.1:2121,8888',
      },
    ],
  };
}

export function resolveEffectiveContext(configured: ContextSnapshot): ContextSnapshot {
  if (configured.missing_context) {
    return getSafeFallbackContext(
      configured.missing_reason || 'Simulated missing context fault — safe low-interaction fallback engaged',
    );
  }
  return configured;
}
