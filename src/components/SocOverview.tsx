import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Lock,
  Search,
  ShieldCheck,
} from 'lucide-react';
import type {
  BehaviourStage,
  DecisionRecord,
  LabStateSummary,
  SessionRecord,
} from '../types/deception';

interface SocOverviewProps {
  summary: LabStateSummary;
  decisions: DecisionRecord[];
  sessions: SessionRecord[];
  onRunPipeline: () => Promise<void>;
  isRunningPipeline: boolean;
}

const STAGE_LABEL: Record<BehaviourStage, string> = {
  reconnaissance: 'Reconnaissance',
  credential_probing: 'Credential Probing',
  exploitation: 'Exploitation',
  post_compromise: 'Post-Compromise',
  benign: 'Benign Baseline',
  unknown: 'Unknown / Ambiguous',
};

const STAGE_TONE: Record<BehaviourStage, string> = {
  reconnaissance: 'text-sky-400',
  credential_probing: 'text-amber-400',
  exploitation: 'text-rose-400',
  post_compromise: 'text-red-400',
  benign: 'text-emerald-400',
  unknown: 'text-slate-400',
};

export const SocOverview: React.FC<SocOverviewProps> = ({
  summary,
  decisions,
  sessions,
  onRunPipeline,
  isRunningPipeline,
}) => {
  const [stageFilter, setStageFilter] = useState<'all' | BehaviourStage>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedDecisionId, setSelectedDecisionId] = useState<string | null>(null);

  const filteredDecisions = useMemo(() => {
    return decisions.filter((d) => {
      if (stageFilter !== 'all' && d.behaviour_profile.stage !== stageFilter) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          d.session_id.toLowerCase().includes(q) ||
          d.selected_decoy.toLowerCase().includes(q) ||
          d.behaviour_profile.stage.toLowerCase().includes(q) ||
          d.rationale.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [decisions, stageFilter, searchQuery]);

  const activeDecision = useMemo(() => {
    if (!filteredDecisions.length) return null;
    if (selectedDecisionId) {
      const found = filteredDecisions.find((d) => d.decision_id === selectedDecisionId);
      if (found) return found;
    }
    return filteredDecisions[0];
  }, [filteredDecisions, selectedDecisionId]);

  const activeSession = useMemo(() => {
    if (!activeDecision) return null;
    return sessions.find((s) => s.session_id === activeDecision.session_id) || null;
  }, [activeDecision, sessions]);

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-400">Decisions Logged</div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-slate-100 font-mono tabular-nums">
              {summary.total_decisions}
            </span>
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              {summary.total_sessions} sessions · {summary.total_events} events
            </span>
          </div>
        </div>

        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-400">Average Selection Latency</div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-sky-400 font-mono tabular-nums">
              {summary.avg_latency_ms.toFixed(3)} ms
            </span>
            <span className="text-xs text-slate-400">Weighted S(h|b,c)</span>
          </div>
        </div>

        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-400">Containment Violations</div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-emerald-400 font-mono tabular-nums">
              {summary.containment_violations}
            </span>
            <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400">
              <ShieldCheck className="w-3.5 h-3.5" />
              Egress Isolated
            </span>
          </div>
        </div>

        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-400">Audit Chain & Fallbacks</div>
          <div className="mt-2 flex items-baseline justify-between">
            <span
              className={`inline-flex items-center gap-1.5 text-sm font-semibold ${
                summary.chain_verification.valid ? 'text-emerald-400' : 'text-rose-400'
              }`}
            >
              {summary.chain_verification.valid ? (
                <>
                  <Lock className="w-4 h-4" />
                  Chain Verified
                </>
              ) : (
                <>
                  <AlertTriangle className="w-4 h-4" />
                  Chain Mismatch
                </>
              )}
            </span>
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              {summary.missing_context_fallbacks} fallbacks
            </span>
          </div>
        </div>
      </div>

      {/* Decisions Table & Filters */}
      <div className="bg-[#0D1526] border border-slate-800 rounded-xl overflow-hidden">
        <div className="p-5 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Honeypot Selection Decisions
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Select any row to trace behaviour profiling, context constraints, and S(h|b,c) score math.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search session or decoy..."
                className="pl-8 pr-3 py-1.5 text-xs bg-[#080E1C] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500 w-52"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-[#080E1C] border border-slate-800 rounded-lg overflow-x-auto">
              {(
                [
                  ['all', 'All'],
                  ['reconnaissance', 'Recon'],
                  ['credential_probing', 'Credential'],
                  ['exploitation', 'Exploit'],
                  ['post_compromise', 'Post-Comp'],
                  ['benign', 'Benign'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setStageFilter(key)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    stageFilter === key
                      ? 'bg-sky-600/20 text-sky-300 border border-sky-500/30'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {filteredDecisions.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm text-slate-400">
              No selection decisions match your current filter.
            </p>
            <button
              type="button"
              onClick={onRunPipeline}
              disabled={isRunningPipeline}
              className="mt-4 px-4 py-2 text-xs font-medium text-white bg-sky-600 hover:bg-sky-500 rounded-lg transition-colors disabled:opacity-50"
            >
              {isRunningPipeline ? 'Running Pipeline...' : 'Evaluate Existing Sessions'}
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#080E1C] text-xs font-medium text-slate-400">
                  <th className="py-2.5 px-4">Logged At (UTC)</th>
                  <th className="py-2.5 px-4">Session ID</th>
                  <th className="py-2.5 px-4">Behaviour Estimate</th>
                  <th className="py-2.5 px-4 text-right">Confidence</th>
                  <th className="py-2.5 px-4">Selected Decoy</th>
                  <th className="py-2.5 px-4 text-right">Top Score</th>
                  <th className="py-2.5 px-4 text-right">Latency</th>
                  <th className="py-2.5 px-4">Mode</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {filteredDecisions.slice(0, 25).map((rec) => {
                  const isSelected = activeDecision?.decision_id === rec.decision_id;
                  const topScore = rec.candidates_ranked[0]?.score;
                  return (
                    <tr
                      key={rec.decision_id}
                      onClick={() => setSelectedDecisionId(rec.decision_id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-sky-950/35' : 'hover:bg-slate-800/35'
                      }`}
                    >
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {rec.logged_at.replace('T', ' ').slice(0, 19)}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-200 max-w-[200px] truncate">
                        {rec.session_id}
                      </td>
                      <td
                        className={`py-2.5 px-4 font-medium whitespace-nowrap ${
                          STAGE_TONE[rec.behaviour_profile.stage]
                        }`}
                      >
                        {STAGE_LABEL[rec.behaviour_profile.stage]}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-300">
                        {Math.round(rec.behaviour_profile.confidence * 100)}%
                      </td>
                      <td className="py-2.5 px-4 font-mono font-medium text-slate-100 whitespace-nowrap">
                        {rec.selected_decoy}
                        {rec.fallback_used && (
                          <span className="ml-2 text-amber-400 font-sans font-normal">
                            · Fallback
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-200">
                        {topScore !== undefined ? topScore.toFixed(3) : '—'}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">
                        {rec.decision_latency_ms.toFixed(3)} ms
                      </td>
                      <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                        {rec.execution_mode === 'recommendation_only'
                          ? 'Recommendation'
                          : 'Active Sim'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Explainable Rationale & 6-Stage Pipeline Inspector */}
      {activeDecision && (
        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-6 space-y-6">
          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-2 pb-4 border-b border-slate-800">
            <div>
              <div className="text-xs text-slate-400 font-mono">
                Decision {activeDecision.decision_id.slice(0, 8)} · Policy v
                {activeDecision.policy_version} · Context v{activeDecision.context_version}
              </div>
              <h3 className="text-base font-semibold text-slate-100 mt-1">
                Explainable Rationale & Pipeline Trace
              </h3>
            </div>
            <div className="text-xs text-slate-400 font-mono tabular-nums">
              Weights: w1={activeDecision.weights.w1} · w2={activeDecision.weights.w2} · w3=
              {activeDecision.weights.w3} · w4={activeDecision.weights.w4}
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs">
            {[
              {
                step: '01. Ingestion',
                val: `${activeSession?.event_count ?? '—'} events`,
                sub: activeSession?.source_pseudonym ?? 'HMAC pseudonym',
              },
              {
                step: '02. Features',
                val: `${activeSession?.features.unique_services ?? '—'} svc · ${activeSession?.features.request_path_diversity ?? '—'} paths`,
                sub: `${activeSession?.features.connection_rate_per_min ?? 0} req/min`,
              },
              {
                step: '03. Behaviour (b)',
                val: STAGE_LABEL[activeDecision.behaviour_profile.stage],
                sub: `${Math.round(activeDecision.behaviour_profile.confidence * 100)}%`,
              },
              {
                step: '04. Context (c)',
                val: activeDecision.missing_context
                  ? 'Missing Fallback'
                  : `v${activeDecision.context_version}`,
                sub: `Service: ${activeDecision.behaviour_profile.primary_service}`,
              },
              {
                step: '05. Policy S(h|b,c)',
                val: activeDecision.selected_decoy,
                sub: `${activeDecision.candidates_ranked.length} ranked · ${activeDecision.rejected_candidates.length} gated`,
              },
              {
                step: '06. Audit Record',
                val: 'SHA-256 Chained',
                sub: `${activeDecision.record_hash.slice(0, 12)}...`,
              },
            ].map((stage, idx) => (
              <div
                key={stage.step}
                className="p-3 bg-[#080E1C] rounded-lg border border-slate-800"
              >
                <div className="flex items-center justify-between text-slate-400 font-medium">
                  <span>{stage.step}</span>
                  {idx < 5 && (
                    <ChevronRight className="w-3.5 h-3.5 text-slate-600 hidden md:block" />
                  )}
                </div>
                <div className="mt-1.5 font-semibold text-slate-100 truncate">{stage.val}</div>
                <div className="mt-0.5 text-slate-500 font-mono truncate">{stage.sub}</div>
              </div>
            ))}
          </div>

          <div className="p-4 bg-[#080E1C] border border-slate-800 rounded-lg flex items-start gap-3">
            <CheckCircle2 className="w-4 h-4 text-sky-400 mt-0.5 shrink-0" />
            <div className="text-sm text-slate-200 space-y-1">
              <p className="font-medium text-slate-100">{activeDecision.rationale}</p>
              <p className="text-xs text-slate-400">
                Evidence: {activeDecision.behaviour_profile.evidence.join(' · ')}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div>
              <h4 className="text-xs font-semibold text-slate-300 mb-3">
                Ranked Eligible Candidates — S(h|b,c) = w1·B + w2·C + w3·T - w4·K
              </h4>
              <div className="space-y-3">
                {activeDecision.candidates_ranked.map((cand, i) => {
                  const isWinner = cand.decoy_id === activeDecision.selected_decoy;
                  const pct = Math.max(0, Math.min(100, Math.round(cand.score * 100)));
                  return (
                    <div
                      key={cand.decoy_id}
                      className={`p-3.5 rounded-lg border ${
                        isWinner
                          ? 'border-sky-500/60 bg-sky-950/30'
                          : 'border-slate-800 bg-[#080E1C]'
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs">
                        <div className="font-medium text-slate-100">
                          {i + 1}. {cand.name}{' '}
                          <span className="font-mono text-slate-400">({cand.decoy_id})</span>
                          {isWinner && (
                            <span className="ml-2 text-sky-400 font-semibold">· Selected</span>
                          )}
                        </div>
                        <span className="font-mono font-semibold tabular-nums text-slate-100">
                          S = {cand.score.toFixed(4)}
                        </span>
                      </div>

                      <div className="mt-2 h-2 w-full bg-slate-800 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            isWinner ? 'bg-sky-500' : 'bg-slate-600'
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>

                      <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs font-mono tabular-nums text-slate-400">
                        <span>B={cand.breakdown.B.toFixed(2)}</span>
                        <span>C={cand.breakdown.C.toFixed(2)}</span>
                        <span>T={cand.breakdown.T.toFixed(2)}</span>
                        <span>K=-{cand.breakdown.K.toFixed(2)}</span>
                        <span className="text-slate-500 font-sans">Tier: {cand.tier}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="space-y-5">
              <div>
                <h4 className="text-xs font-semibold text-slate-300 mb-3">
                  Rejected Candidates & Guardrail Gates
                </h4>
                {activeDecision.rejected_candidates.length === 0 ? (
                  <div className="p-4 border border-slate-800 bg-[#080E1C] rounded-lg text-xs text-slate-400">
                    No candidates were blocked by allowlist, health, CPU cap, or Scope Gate 5.6.
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {activeDecision.rejected_candidates.map((rej) => (
                      <div
                        key={rej.decoy_id}
                        className="p-3.5 border border-amber-800/60 bg-amber-950/30 rounded-lg text-xs"
                      >
                        <div className="flex items-center justify-between font-medium text-slate-100">
                          <span>
                            {rej.name}{' '}
                            <span className="font-mono text-slate-400">({rej.decoy_id})</span>
                          </span>
                          <span className="font-mono text-amber-400">{rej.gate}</span>
                        </div>
                        <p className="mt-1 text-amber-200/90">{rej.reason}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {activeSession && (
                <div>
                  <h4 className="text-xs font-semibold text-slate-300 mb-3">
                    Extracted Session Feature Vector
                  </h4>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-xs">
                    {[
                      ['Events', activeSession.features.event_count],
                      ['Unique Services', activeSession.features.unique_services],
                      ['Rate / min', activeSession.features.connection_rate_per_min],
                      ['Auth Attempts', activeSession.features.auth_attempts],
                      [
                        'Auth Fail Ratio',
                        activeSession.features.auth_failure_ratio === null
                          ? 'null (0 auth)'
                          : `${Math.round(activeSession.features.auth_failure_ratio * 100)}%`,
                      ],
                      ['Path Diversity', activeSession.features.request_path_diversity],
                      ['Exploit Hits', activeSession.features.exploit_pattern_count],
                      ['Cmd Families', activeSession.features.command_family_count],
                      ['Duration', `${activeSession.features.session_duration_sec}s`],
                    ].map(([k, v]) => (
                      <div
                        key={String(k)}
                        className="p-2.5 bg-[#080E1C] border border-slate-800 rounded-lg"
                      >
                        <div className="text-slate-400">{k}</div>
                        <div className="mt-0.5 font-mono font-semibold tabular-nums text-slate-100">
                          {String(v)}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
