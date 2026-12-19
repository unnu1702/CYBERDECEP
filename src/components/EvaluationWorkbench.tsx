import React, { useEffect, useState } from 'react';
import { BarChart3, Download, Play } from 'lucide-react';
import type { EvaluationReport, PolicyConfig, ProfilerMode } from '../types/deception';

interface EvaluationWorkbenchProps {
  policyConfig: PolicyConfig;
}

export const EvaluationWorkbench: React.FC<EvaluationWorkbenchProps> = ({ policyConfig }) => {
  const [split, setSplit] = useState<'held_out' | 'all'>('held_out');
  const [profilerMode, setProfilerMode] = useState<ProfilerMode>(policyConfig.profiler_mode);
  const [trials, setTrials] = useState<number>(5);
  const [report, setReport] = useState<EvaluationReport | null>(null);
  const [isRunning, setIsRunning] = useState(false);

  const runEvaluation = async () => {
    setIsRunning(true);
    try {
      const resp = await fetch('/api/evaluation/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          split,
          profilerMode,
          trialsPerScenario: trials,
          weights: policyConfig.weights,
        }),
      });
      const data = await resp.json();
      if (resp.ok) setReport(data);
    } finally {
      setIsRunning(false);
    }
  };

  useEffect(() => {
    void runEvaluation();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const csvUrl = `/api/evaluation/csv?split=${split}&profilerMode=${profilerMode}`;

  return (
    <div className="space-y-6">
      <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Baselines (B1–B4) & Proposed Context-Aware Policy (P) Ablation Suite
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 font-mono">
            Weights: w1={policyConfig.weights.w1}, w2={policyConfig.weights.w2}, w3=
            {policyConfig.weights.w3}, w4={policyConfig.weights.w4}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <select
            value={split}
            onChange={(e) => setSplit(e.target.value as 'held_out' | 'all')}
            className="px-3 py-2 bg-[#080E1C] border border-slate-700 rounded-lg text-slate-100"
          >
            <option value="held_out">Held-Out Test Split (10 Scenarios)</option>
            <option value="all">Validation + Held-Out (14 Scenarios)</option>
          </select>

          <select
            value={profilerMode}
            onChange={(e) => setProfilerMode(e.target.value as ProfilerMode)}
            className="px-3 py-2 bg-[#080E1C] border border-slate-700 rounded-lg text-slate-100"
          >
            <option value="rule_engine_v1">Rule Engine Profiler</option>
            <option value="statistical_scorer_v1">Statistical Scorer Profiler</option>
          </select>

          <label className="inline-flex items-center gap-1.5 text-slate-300">
            <span>Trials:</span>
            <input
              type="number"
              min={1}
              max={20}
              value={trials}
              onChange={(e) => setTrials(Number(e.target.value))}
              className="w-14 px-2 py-1.5 bg-[#080E1C] border border-slate-700 rounded-lg font-mono tabular-nums text-slate-100"
            />
          </label>

          <button
            type="button"
            onClick={runEvaluation}
            disabled={isRunning}
            className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            {isRunning ? 'Running...' : 'Run Benchmark'}
          </button>

          <a
            href={csvUrl}
            className="px-3.5 py-2 bg-[#080E1C] border border-slate-700 hover:border-slate-600 text-slate-200 font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </a>
        </div>
      </div>

      {report && (
        <>
          <div className="bg-[#0D1526] border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <BarChart3 className="w-4 h-4 text-sky-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  01. Comparative Policy Metrics ({report.split === 'held_out' ? 'Held-Out' : 'All'}{' '}
                  · {report.trials_per_scenario} repeated trials/scenario)
                </h3>
              </div>
              <span className="text-xs font-mono text-slate-400">
                Generated {report.generated_at.slice(0, 19).replace('T', ' ')} UTC
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#080E1C] text-slate-400 font-medium">
                    <th className="py-2.5 px-4">Variant</th>
                    <th className="py-2.5 px-4 text-right">Accuracy</th>
                    <th className="py-2.5 px-4 text-right">Macro-F1</th>
                    <th className="py-2.5 px-4 text-right">FPR</th>
                    <th className="py-2.5 px-4 text-right">False Selection</th>
                    <th className="py-2.5 px-4 text-right">Median Latency</th>
                    <th className="py-2.5 px-4 text-right">P95 Latency</th>
                    <th className="py-2.5 px-4 text-right">Violations</th>
                    <th className="py-2.5 px-4 text-right">Fallback Rate</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {report.summaries.map((row) => {
                    const isProposed = row.policy === 'P_Proposed_Context_Aware';
                    return (
                      <tr
                        key={row.policy}
                        className={isProposed ? 'bg-sky-950/35 font-medium' : 'hover:bg-slate-800/35'}
                      >
                        <td className="py-3 px-4 text-slate-100">{row.label}</td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-100">
                          {row.selection_accuracy_pct.toFixed(1)}% ({row.correct_count}/
                          {row.total_count})
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                          {row.macro_f1_pct !== null ? `${row.macro_f1_pct.toFixed(1)}%` : 'N/A'}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                          {row.false_positive_rate_pct !== null
                            ? `${row.false_positive_rate_pct.toFixed(1)}%`
                            : 'N/A'}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                          {row.false_selection_rate_pct.toFixed(1)}%
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                          {row.median_latency_ms.toFixed(3)} ms
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                          {row.p95_latency_ms.toFixed(3)} ms
                        </td>
                        <td
                          className={`py-3 px-4 text-right font-mono tabular-nums ${
                            row.containment_violations > 0 ? 'text-rose-400' : 'text-emerald-400'
                          }`}
                        >
                          {row.containment_violations}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400">
                          {row.fallback_rate_pct.toFixed(1)}%
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-6 space-y-4">
              <h3 className="text-sm font-semibold text-slate-100">
                02. Selection Accuracy Comparison
              </h3>
              <div className="space-y-3.5">
                {report.summaries.map((row) => {
                  const isProposed = row.policy === 'P_Proposed_Context_Aware';
                  return (
                    <div key={row.policy} className="space-y-1 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-slate-200">{row.label}</span>
                        <span className="font-mono tabular-nums text-slate-100">
                          {row.selection_accuracy_pct.toFixed(1)}%
                        </span>
                      </div>
                      <div className="h-2.5 w-full bg-slate-800 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            isProposed ? 'bg-sky-500' : 'bg-slate-600'
                          }`}
                          style={{ width: `${row.selection_accuracy_pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-6 space-y-4">
              <h3 className="text-sm font-semibold text-slate-100">
                03. Behaviour Profiler Per-Class Precision / Recall / F1
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400 font-medium">
                      <th className="py-2 pr-3">Stage</th>
                      <th className="py-2 px-3 text-right">Support</th>
                      <th className="py-2 px-3 text-right">Precision</th>
                      <th className="py-2 px-3 text-right">Recall</th>
                      <th className="py-2 pl-3 text-right">F1</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {report.per_class_metrics
                      .filter((m) => m.support > 0)
                      .map((m) => (
                        <tr key={m.stage}>
                          <td className="py-2 pr-3 font-mono text-slate-200">{m.stage}</td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-400">
                            {m.support}
                          </td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-200">
                            {m.precision.toFixed(1)}%
                          </td>
                          <td className="py-2 px-3 text-right font-mono tabular-nums text-slate-200">
                            {m.recall.toFixed(1)}%
                          </td>
                          <td className="py-2 pl-3 text-right font-mono tabular-nums font-medium text-sky-400">
                            {m.f1.toFixed(1)}%
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div className="bg-[#0D1526] border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-slate-100">
                04. Per-Scenario Predictions vs Independent Suitability Rubric
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Inspect exactly where static, naive-rule, and single-factor ablations diverge from expected safe decoys.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#080E1C] text-slate-400 font-medium">
                    <th className="py-2.5 px-4">Scenario</th>
                    <th className="py-2.5 px-4">Expected Stage</th>
                    <th className="py-2.5 px-4">Rubric Decoy</th>
                    <th className="py-2.5 px-4">B1 Static</th>
                    <th className="py-2.5 px-4">B2 Rules</th>
                    <th className="py-2.5 px-4">B3 Beh-Only</th>
                    <th className="py-2.5 px-4">B4 Ctx-Only</th>
                    <th className="py-2.5 px-4">P Proposed</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 font-mono">
                  {report.scenario_rows.map((row) => {
                    const renderCell = (key: string) => {
                      const val = row.predictions[key];
                      const match = val === row.expected_decoy;
                      return (
                        <td
                          className={`py-2.5 px-4 ${
                            match ? 'text-emerald-400 font-medium' : 'text-rose-400'
                          }`}
                        >
                          {val}
                        </td>
                      );
                    };
                    return (
                      <tr key={row.scenario_id} className="hover:bg-slate-800/35">
                        <td className="py-2.5 px-4 font-sans text-slate-100">
                          {row.scenario_name}
                        </td>
                        <td className="py-2.5 px-4 text-slate-400">{row.expected_stage}</td>
                        <td className="py-2.5 px-4 font-semibold text-slate-100">
                          {row.expected_decoy}
                        </td>
                        {renderCell('B1_Static')}
                        {renderCell('B2_Simple_Rules')}
                        {renderCell('B3_Behaviour_Only')}
                        {renderCell('B4_Context_Only')}
                        {renderCell('P_Proposed_Context_Aware')}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
