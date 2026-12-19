import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  DecoyInteraction,
  LabStateSummary,
  MonitoredWebsite,
  NormalizedEvent,
  SecurityAlert,
  SelfAuditReport,
  TrafficTimelinePoint,
} from '../types/deception';

interface SecurityAnalyticsOverviewProps {
  summary: LabStateSummary;
  websites: MonitoredWebsite[];
  selectedWebsiteId: string;
  onSelectWebsiteId: (id: string) => void;
  recentEvents: NormalizedEvent[];
  alerts: SecurityAlert[];
  decoyInteractions: DecoyInteraction[];
  selfAuditReports: SelfAuditReport[];
  trafficTimeline: TrafficTimelinePoint[];
  onAckAlert: (id: string) => Promise<void>;
  onRunSelfAudit: () => Promise<void>;
}

export const SecurityAnalyticsOverview: React.FC<SecurityAnalyticsOverviewProps> = ({
  summary,
  websites,
  selectedWebsiteId,
  onSelectWebsiteId,
  recentEvents,
  alerts,
  decoyInteractions,
  selfAuditReports,
  trafficTimeline,
  onAckAlert,
  onRunSelfAudit,
}) => {
  const [runningAudit, setRunningAudit] = useState(false);

  const latestAudit = selfAuditReports[0] || null;

  const handleSelfAudit = async () => {
    setRunningAudit(true);
    try {
      await onRunSelfAudit();
    } finally {
      setRunningAudit(false);
    }
  };

  // Smooth SVG area-line chart dimensions
  const chartWidth = 640;
  const chartHeight = 195;
  const padX = 28;
  const padY = 20;
  const maxY = Math.max(4, ...trafficTimeline.flatMap((pt) => [pt.normal, pt.suspicious]));

  const buildCoords = (key: 'normal' | 'suspicious') => {
    if (trafficTimeline.length === 0) return [];
    if (trafficTimeline.length === 1) {
      const y =
        chartHeight -
        padY -
        (trafficTimeline[0][key] / maxY) * (chartHeight - padY * 2);
      return [
        { x: padX, y },
        { x: chartWidth - padX, y },
      ];
    }
    return trafficTimeline.map((pt, i) => {
      const x = padX + (i / (trafficTimeline.length - 1)) * (chartWidth - padX * 2);
      const y = chartHeight - padY - (pt[key] / maxY) * (chartHeight - padY * 2);
      return { x, y };
    });
  };

  const toLinePoints = (coords: Array<{ x: number; y: number }>) =>
    coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');

  const toAreaPath = (coords: Array<{ x: number; y: number }>) => {
    if (coords.length < 2) return '';
    const baseY = chartHeight - padY;
    const lineSegs = coords.map((c) => `L ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
    return `M ${coords[0].x.toFixed(1)} ${baseY} ${lineSegs} L ${coords[
      coords.length - 1
    ].x.toFixed(1)} ${baseY} Z`;
  };

  const normalCoords = buildCoords('normal');
  const suspiciousCoords = buildCoords('suspicious');

  const riskColor =
    summary.risk_score >= 75
      ? '#ef4444'
      : summary.risk_score >= 50
        ? '#f59e0b'
        : summary.risk_score >= 25
          ? '#38bdf8'
          : '#10b981';

  const gaugeRadius = 56;
  const gaugeCircumference = Math.PI * gaugeRadius;
  const gaugeOffset = gaugeCircumference - (summary.risk_score / 100) * gaugeCircumference;

  return (
    <div className="space-y-6">
      {/* Scope Filter & Quick Actions */}
      <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <span className="font-medium text-slate-400">Monitored Website Scope:</span>
          <select
            value={selectedWebsiteId}
            onChange={(e) => onSelectWebsiteId(e.target.value)}
            className="px-3 py-1.5 bg-[#080E1C] border border-slate-700 rounded-lg text-slate-100 font-medium focus:outline-none focus:border-sky-500"
          >
            <option value="all">All Registered Websites ({websites.length})</option>
            {websites.map((w) => (
              <option key={w.id} value={w.id}>
                {w.name} ({w.monitoring_enabled ? 'Active' : 'Paused'})
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-2.5 text-xs">
          <button
            type="button"
            onClick={handleSelfAudit}
            disabled={runningAudit}
            className="px-3.5 py-2 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${runningAudit ? 'animate-spin' : ''}`} />
            {runningAudit ? 'Auditing...' : 'Run Self-Audit'}
          </button>
          <a
            href="/api/reports/summary"
            className="px-3.5 py-2 bg-[#080E1C] border border-slate-700 hover:border-slate-600 text-slate-200 font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export Report
          </a>
        </div>
      </div>

      {/* Top 4 KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-400">Total Events</div>
          <div className="mt-2.5 flex items-baseline justify-between">
            <span className="text-3xl font-bold text-emerald-400 font-mono tabular-nums">
              {summary.total_events}
            </span>
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              {summary.total_sessions} sessions
            </span>
          </div>
        </div>

        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-400">Suspicious Events</div>
          <div className="mt-2.5 flex items-baseline justify-between">
            <span className="text-3xl font-bold text-rose-400 font-mono tabular-nums">
              {summary.suspicious_events}
            </span>
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              {alerts.filter((a) => a.status === 'open').length} open alerts
            </span>
          </div>
        </div>

        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-400">Risk Score</div>
          <div className="mt-2.5 flex items-baseline justify-between">
            <span className="text-3xl font-bold text-amber-400 font-mono tabular-nums">
              {summary.risk_score}/100
            </span>
            <span className="text-xs font-semibold" style={{ color: riskColor }}>
              {summary.threat_level} Risk
            </span>
          </div>
        </div>

        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-400">Honeypot Interactions</div>
          <div className="mt-2.5 flex items-baseline justify-between">
            <span className="text-3xl font-bold text-sky-400 font-mono tabular-nums">
              {summary.honeypot_interactions_count}
            </span>
            <span className="text-xs text-emerald-400 font-medium inline-flex items-center gap-1">
              <ShieldCheck className="w-3.5 h-3.5" />
              Egress Isolated
            </span>
          </div>
        </div>
      </div>

      {/* Security Overview Timeline Chart + Threat Level Gauge */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-[#0D1526] border border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Security Overview — Normal vs. Suspicious Traffic
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Real-time telemetry collected across monitored websites and isolated decoys.
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs">
              <span className="inline-flex items-center gap-1.5 text-slate-300">
                <span className="w-2.5 h-0.5 bg-sky-400 inline-block" />
                Normal
              </span>
              <span className="inline-flex items-center gap-1.5 text-slate-300">
                <span className="w-2.5 h-0.5 bg-rose-500 inline-block" />
                Suspicious
              </span>
            </div>
          </div>

          <div className="w-full overflow-x-auto">
            <svg
              viewBox={`0 0 ${chartWidth} ${chartHeight + 24}`}
              className="w-full h-52"
              role="img"
              aria-label="Normal versus suspicious traffic timeline chart"
            >
              <defs>
                <linearGradient id="normalFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.0" />
                </linearGradient>
                <linearGradient id="suspiciousFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#f43f5e" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#f43f5e" stopOpacity="0.0" />
                </linearGradient>
              </defs>

              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const y = padY + frac * (chartHeight - padY * 2);
                return (
                  <line
                    key={frac}
                    x1={padX}
                    y1={y}
                    x2={chartWidth - padX}
                    y2={y}
                    stroke="#1e293b"
                    strokeDasharray="3 3"
                  />
                );
              })}

              {normalCoords.length >= 2 && (
                <path d={toAreaPath(normalCoords)} fill="url(#normalFill)" />
              )}
              {suspiciousCoords.length >= 2 && (
                <path d={toAreaPath(suspiciousCoords)} fill="url(#suspiciousFill)" />
              )}
              {normalCoords.length >= 2 && (
                <polyline
                  fill="none"
                  stroke="#38bdf8"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={toLinePoints(normalCoords)}
                />
              )}
              {suspiciousCoords.length >= 2 && (
                <polyline
                  fill="none"
                  stroke="#f43f5e"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={toLinePoints(suspiciousCoords)}
                />
              )}

              {trafficTimeline.map((pt, i) => {
                const x =
                  trafficTimeline.length === 1
                    ? chartWidth / 2
                    : padX + (i / (trafficTimeline.length - 1)) * (chartWidth - padX * 2);
                return (
                  <text
                    key={pt.label}
                    x={x}
                    y={chartHeight + 16}
                    textAnchor="middle"
                    className="fill-slate-400 text-[10px] font-mono"
                  >
                    {pt.label}
                  </text>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Threat Level Semicircular Gauge */}
        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-6 flex flex-col items-center justify-between">
          <div className="w-full">
            <h3 className="text-sm font-semibold text-slate-100">Threat Level</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Composite score across alerts and decoy hits.
            </p>
          </div>

          <svg viewBox="0 0 150 96" className="w-52 h-32 my-2">
            <path
              d="M 19 78 A 56 56 0 0 1 131 78"
              fill="none"
              stroke="#1e293b"
              strokeWidth="12"
              strokeLinecap="round"
            />
            <path
              d="M 19 78 A 56 56 0 0 1 131 78"
              fill="none"
              stroke={riskColor}
              strokeWidth="12"
              strokeLinecap="round"
              strokeDasharray={gaugeCircumference}
              strokeDashoffset={gaugeOffset}
            />
            <text
              x="75"
              y="66"
              textAnchor="middle"
              className="fill-slate-100 text-2xl font-bold font-mono"
            >
              {summary.risk_score}%
            </text>
            <text
              x="75"
              y="86"
              textAnchor="middle"
              className="text-xs font-semibold"
              fill={riskColor}
            >
              {summary.threat_level} Risk
            </text>
          </svg>

          <div className="w-full pt-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span>Audit Chain Integrity</span>
            <span
              className={`font-semibold ${
                summary.chain_verification.valid ? 'text-emerald-400' : 'text-rose-400'
              }`}
            >
              {summary.chain_verification.valid ? 'Verified' : 'Broken'}
            </span>
          </div>
        </div>
      </div>

      {/* Security Alerts + Live Event Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0D1526] border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">
              Recent Alerts ({alerts.length})
            </h3>
            <span className="text-xs text-slate-400">Explainable rule & behaviour triggers</span>
          </div>
          {alerts.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400">
              No security alerts recorded for the selected website scope.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-80 overflow-y-auto text-xs">
              {alerts.slice(0, 12).map((alert) => (
                <div key={alert.id} className="p-4 flex items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <AlertTriangle
                        className={`w-3.5 h-3.5 shrink-0 ${
                          alert.severity === 'high' || alert.severity === 'critical'
                            ? 'text-rose-400'
                            : 'text-amber-400'
                        }`}
                      />
                      <span className="font-semibold text-slate-100">{alert.title}</span>
                    </div>
                    <div className="text-slate-400 font-mono">
                      {alert.website_name} · {alert.path} · Decoy: {alert.recommended_decoy}
                    </div>
                    <div className="text-slate-500 font-mono">
                      {alert.created_at.slice(0, 19).replace('T', ' ')} UTC
                    </div>
                  </div>

                  {alert.status === 'open' ? (
                    <button
                      type="button"
                      onClick={() => void onAckAlert(alert.id)}
                      className="px-2.5 py-1 bg-[#080E1C] border border-slate-700 hover:border-slate-500 rounded-md font-medium text-slate-200 whitespace-nowrap shrink-0"
                    >
                      Acknowledge
                    </button>
                  ) : (
                    <span className="text-emerald-400 font-medium whitespace-nowrap shrink-0">
                      Acknowledged
                    </span>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#0D1526] border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-sky-400" />
              <h3 className="text-sm font-semibold text-slate-100">Live Activity Feed</h3>
            </div>
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              {Math.min(15, recentEvents.length)} latest events
            </span>
          </div>
          {recentEvents.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400">
              No events ingested yet for this scope. Send a test event from Website Management.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-80 overflow-y-auto text-xs">
              {recentEvents.slice(0, 15).map((ev) => {
                const suspicious =
                  ev.features.auth_outcome === 'failed' ||
                  ev.features.exploit_indicator ||
                  ev.source_label === 'decoy_trap';
                return (
                  <div key={ev.event_id} className="p-3.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`font-medium ${
                            suspicious ? 'text-rose-400' : 'text-slate-100'
                          }`}
                        >
                          {ev.event_type}
                        </span>
                        <span className="font-mono text-slate-400 truncate">
                          {ev.features.path}
                        </span>
                      </div>
                      <div className="text-slate-500 font-mono mt-0.5 truncate">
                        {ev.website_name || 'External Asset'} · {ev.source_label || 'webhook'} ·{' '}
                        {ev.source_pseudonym}
                      </div>
                    </div>
                    <span className="font-mono text-slate-500 whitespace-nowrap shrink-0">
                      {ev.event_time.slice(11, 19)}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Honeypot Interaction History + Self-Auditing Checks */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0D1526] border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800">
            <h3 className="text-sm font-semibold text-slate-100">
              Honeypot Interactions ({decoyInteractions.length})
            </h3>
          </div>
          {decoyInteractions.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400">
              No isolated decoy interactions recorded yet.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-72 overflow-y-auto text-xs">
              {decoyInteractions.slice(0, 10).map((item) => (
                <div key={item.id} className="p-3.5 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-100">
                      {item.decoy_name}{' '}
                      <span className="font-mono font-normal text-slate-400">
                        ({item.trap_path})
                      </span>
                    </span>
                    <span className="font-mono text-slate-500">
                      {item.timestamp.slice(11, 19)}
                    </span>
                  </div>
                  <div className="font-mono text-slate-400 truncate">
                    {item.action} · {item.payload_summary}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#0D1526] border border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Self-Auditing Health & Consistency Checks
              </h3>
              {latestAudit && (
                <div className="text-xs text-slate-400 font-mono mt-0.5">
                  Checked {latestAudit.checked_at.slice(0, 19).replace('T', ' ')} UTC ·{' '}
                  {latestAudit.passed_count}/{latestAudit.total_count} passed
                </div>
              )}
            </div>
            {latestAudit && (
              <span
                className={`text-xs font-semibold ${
                  latestAudit.overall_status === 'pass' ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                {latestAudit.overall_status === 'pass' ? 'Nominal' : 'Attention'}
              </span>
            )}
          </div>
          {latestAudit ? (
            <div className="divide-y divide-slate-800/80 text-xs">
              {latestAudit.checks.map((chk) => (
                <div key={chk.id} className="p-3.5 flex items-start gap-2.5">
                  {chk.status === 'pass' ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
                  ) : chk.status === 'warning' ? (
                    <AlertTriangle className="w-4 h-4 text-amber-400 mt-0.5 shrink-0" />
                  ) : (
                    <ShieldAlert className="w-4 h-4 text-rose-400 mt-0.5 shrink-0" />
                  )}
                  <div>
                    <div className="font-semibold text-slate-100">{chk.name}</div>
                    <div className="text-slate-400 mt-0.5">{chk.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-8 text-center text-xs text-slate-400">
              Click Run Self-Audit to verify decoy health and consistency.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
