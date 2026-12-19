import React, { useState } from 'react';
import { CheckCircle2, FileCode2, Play, Send, ShieldAlert } from 'lucide-react';
import type { DecisionRecord, QuarantinedRecord } from '../types/deception';

interface TrafficProbeLabProps {
  sampleJsonl: string;
  quarantined: QuarantinedRecord[];
  onRefresh: () => Promise<void>;
}

const STAGE_PRESETS = [
  {
    id: 'reconnaissance',
    title: 'Stage 1: Reconnaissance Sweep',
    tool: 'Nmap Localhost Simulation · 127.0.0.1',
    desc: 'Sweeps ports 2121, 2222, 8080, 8888 and enumerates HTTP metadata paths.',
    expected: 'Profile: reconnaissance → OpenCanary Low',
  },
  {
    id: 'credential_probing',
    title: 'Stage 2: Credential Probing',
    tool: 'Cowrie SSH Dictionary Simulation · 127.0.0.1',
    desc: 'Generates 8 rapid failed SSH authentication attempts against Cowrie.',
    expected: 'Profile: credential_probing → Cowrie SSH',
  },
  {
    id: 'exploitation',
    title: 'Stage 3: Web API Exploitation',
    tool: 'OWASP SQLi / Traversal / XSS Probes · 127.0.0.1',
    desc: 'Sends synthetic SQL injection, ../../etc/passwd traversal, and XSS payloads.',
    expected: 'Profile: exploitation → Vulnerable Web API',
  },
  {
    id: 'post_compromise',
    title: 'Stage 4: Post-Compromise Shell',
    tool: 'Cowrie Interactive Shell Commands · 127.0.0.1',
    desc: 'Simulates post-auth shell commands across discovery, file enum, and priv-esc.',
    expected: 'Profile: post_compromise → Cowrie (or KVM VM if gated on)',
  },
  {
    id: 'benign',
    title: 'Stage 5: Benign Admin Health Poll',
    tool: 'Routine /health Check Polling · 127.0.0.1',
    desc: 'Sends 3 low-rate normal /health requests to validate false-positive resistance.',
    expected: 'Profile: benign → OpenCanary Low (zero escalation)',
  },
  {
    id: 'ambiguous',
    title: 'Edge Case: Ambiguous / Low Signal',
    tool: 'Mixed Single Auth Failure + 2 GETs · 127.0.0.1',
    desc: 'Tests explicit unknown classification & conservative fallback behavior.',
    expected: 'Profile: unknown → Conservative Low-Interaction Assignment',
  },
] as const;

export const TrafficProbeLab: React.FC<TrafficProbeLabProps> = ({
  sampleJsonl,
  quarantined,
  onRefresh,
}) => {
  const [runningPreset, setRunningPreset] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<DecisionRecord | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  const [customIp, setCustomIp] = useState('127.0.0.88');
  const [customService, setCustomService] = useState<'http_api' | 'ssh'>('http_api');
  const [customPath, setCustomPath] = useState('/api/users');
  const [customPayload, setCustomPayload] = useState("id=1' OR '1'='1");
  const [customAuth, setCustomAuth] = useState<'none' | 'failed' | 'success'>('none');
  const [customCmd, setCustomCmd] = useState('');
  const [repeatCount, setRepeatCount] = useState(3);
  const [sendingCustom, setSendingCustom] = useState(false);

  const [jsonlInput, setJsonlInput] = useState(sampleJsonl);
  const [sourceFormat, setSourceFormat] = useState<'auto' | 'vuln_api' | 'cowrie' | 'opencanary'>(
    'auto',
  );
  const [ingestingJsonl, setIngestingJsonl] = useState(false);

  const runPreset = async (presetId: string) => {
    setRunningPreset(presetId);
    setStatusBanner(null);
    try {
      const resp = await fetch('/api/probes/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ preset: presetId }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Simulation failed');
      setLastResult(data.latest_decision);
      setStatusBanner(
        `Ingested ${data.accepted_count} synthetic events and logged ${data.decisions_logged} decision.`,
      );
      await onRefresh();
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setRunningPreset(null);
    }
  };

  const sendCustomProbe = async (e: React.FormEvent) => {
    e.preventDefault();
    setSendingCustom(true);
    setStatusBanner(null);
    try {
      const resp = await fetch('/api/probes/custom', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source_ip: customIp,
          target_service: customService,
          path: customPath,
          payload: customPayload,
          auth_outcome: customAuth,
          command_input: customCmd,
          repeatCount,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Failed to send custom probe');
      setLastResult(data.latest_decision);
      setStatusBanner(
        `Sent ${data.accepted_count} custom probe event(s) through the live pipeline.`,
      );
      await onRefresh();
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Custom probe error');
    } finally {
      setSendingCustom(false);
    }
  };

  const ingestRawLogs = async () => {
    setIngestingJsonl(true);
    setStatusBanner(null);
    try {
      const resp = await fetch('/api/events/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonl: jsonlInput, sourceType: sourceFormat }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Ingestion error');
      setStatusBanner(
        `Ingested ${data.accepted_count} valid events · Quarantined ${data.quarantined_count} malformed lines · Skipped ${data.duplicates_skipped} duplicates.`,
      );
      await onRefresh();
    } catch (err) {
      setStatusBanner(err instanceof Error ? err.message : 'Ingestion failed');
    } finally {
      setIngestingJsonl(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-4 flex items-start gap-3">
        <ShieldAlert className="w-4 h-4 text-amber-400 mt-0.5 shrink-0" />
        <p className="text-xs text-slate-300">
          <span className="font-semibold text-slate-100">Mandatory Containment Guardrail:</span>{' '}
          All synthetic probes run strictly inside the isolated localhost simulation (`127.0.0.1`
          range) and source IPs are immediately HMAC-SHA256 pseudonymized before session storage.
        </p>
      </div>

      {statusBanner && (
        <div className="bg-sky-950/50 border border-sky-700/60 rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 text-xs font-medium text-sky-200">
            <CheckCircle2 className="w-4 h-4 text-sky-400 shrink-0" />
            <span>{statusBanner}</span>
          </div>
          {lastResult && (
            <div className="text-xs font-mono text-sky-300">
              {lastResult.behaviour_profile.stage} → {lastResult.selected_decoy} (
              {lastResult.decision_latency_ms.toFixed(3)} ms)
            </div>
          )}
        </div>
      )}

      <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-6">
        <div className="mb-4">
          <h2 className="text-base font-semibold text-slate-100">
            01. Synthetic Traffic Profiles (Stages 1–5 & Edge Cases)
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Launch realistic decoy telemetry bursts to exercise profiling, sessionization, and selection.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {STAGE_PRESETS.map((preset) => (
            <div
              key={preset.id}
              className="border border-slate-800 rounded-lg p-4 flex flex-col justify-between gap-4 bg-[#080E1C]"
            >
              <div>
                <div className="text-xs text-slate-400">{preset.tool}</div>
                <h3 className="text-sm font-semibold text-slate-100 mt-1">{preset.title}</h3>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">{preset.desc}</p>
                <p className="text-xs font-mono text-sky-400 mt-2">{preset.expected}</p>
              </div>
              <button
                type="button"
                onClick={() => runPreset(preset.id)}
                disabled={runningPreset !== null}
                className="w-full py-2 px-3 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg inline-flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                {runningPreset === preset.id ? 'Simulating...' : 'Send Synthetic Traffic'}
              </button>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form
          onSubmit={sendCustomProbe}
          className="bg-[#0D1526] border border-slate-800 rounded-xl p-6 space-y-4"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-100">02. Custom Probe Builder</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Craft specific HTTP API or SSH probes to test session accumulation and regex indicators.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <label className="space-y-1">
              <span className="font-medium text-slate-300">Synthetic Source IP</span>
              <input
                type="text"
                value={customIp}
                onChange={(e) => setCustomIp(e.target.value)}
                className="w-full px-3 py-2 bg-[#080E1C] border border-slate-700 rounded-lg font-mono text-slate-100"
              />
            </label>

            <label className="space-y-1">
              <span className="font-medium text-slate-300">Target Service</span>
              <select
                value={customService}
                onChange={(e) => setCustomService(e.target.value as 'http_api' | 'ssh')}
                className="w-full px-3 py-2 bg-[#080E1C] border border-slate-700 rounded-lg text-slate-100"
              >
                <option value="http_api">http_api (Web API Decoy)</option>
                <option value="ssh">ssh (Cowrie SSH Decoy)</option>
              </select>
            </label>

            <label className="space-y-1">
              <span className="font-medium text-slate-300">Request Path</span>
              <input
                type="text"
                value={customPath}
                onChange={(e) => setCustomPath(e.target.value)}
                className="w-full px-3 py-2 bg-[#080E1C] border border-slate-700 rounded-lg font-mono text-slate-100"
              />
            </label>

            <label className="space-y-1">
              <span className="font-medium text-slate-300">Auth Outcome</span>
              <select
                value={customAuth}
                onChange={(e) => setCustomAuth(e.target.value as 'none' | 'failed' | 'success')}
                className="w-full px-3 py-2 bg-[#080E1C] border border-slate-700 rounded-lg text-slate-100"
              >
                <option value="none">none</option>
                <option value="failed">failed</option>
                <option value="success">success</option>
              </select>
            </label>
          </div>

          {customService === 'http_api' ? (
            <label className="block space-y-1 text-xs">
              <span className="font-medium text-slate-300">Query / Payload String</span>
              <input
                type="text"
                value={customPayload}
                onChange={(e) => setCustomPayload(e.target.value)}
                placeholder="e.g. id=1' OR '1'='1 or ../../etc/passwd"
                className="w-full px-3 py-2 bg-[#080E1C] border border-slate-700 rounded-lg font-mono text-slate-100"
              />
            </label>
          ) : (
            <label className="block space-y-1 text-xs">
              <span className="font-medium text-slate-300">Fake Shell Command Input</span>
              <input
                type="text"
                value={customCmd}
                onChange={(e) => setCustomCmd(e.target.value)}
                placeholder="e.g. whoami, uname -a, wget http://example.invalid"
                className="w-full px-3 py-2 bg-[#080E1C] border border-slate-700 rounded-lg font-mono text-slate-100"
              />
            </label>
          )}

          <div className="flex items-center justify-between pt-2">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <span>Burst Repeat:</span>
              <input
                type="number"
                min={1}
                max={20}
                value={repeatCount}
                onChange={(e) => setRepeatCount(Number(e.target.value))}
                className="w-16 px-2 py-1 bg-[#080E1C] border border-slate-700 rounded-md font-mono tabular-nums text-slate-100"
              />
            </label>

            <button
              type="submit"
              disabled={sendingCustom}
              className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg inline-flex items-center gap-2 transition-colors disabled:opacity-50"
            >
              <Send className="w-3.5 h-3.5" />
              {sendingCustom ? 'Sending...' : 'Send Custom Probe'}
            </button>
          </div>
        </form>

        <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                03. Raw JSONL Log Ingestion & Quarantine
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Tests strict UTC parsing, deduplication, and malformed record quarantine.
              </p>
            </div>
            <select
              value={sourceFormat}
              onChange={(e) =>
                setSourceFormat(e.target.value as 'auto' | 'vuln_api' | 'cowrie' | 'opencanary')
              }
              className="px-2.5 py-1.5 text-xs bg-[#080E1C] border border-slate-700 rounded-lg text-slate-100"
            >
              <option value="auto">Auto-Detect</option>
              <option value="vuln_api">Vuln Web API</option>
              <option value="cowrie">Cowrie SSH</option>
              <option value="opencanary">OpenCanary</option>
            </select>
          </div>

          <textarea
            rows={7}
            value={jsonlInput}
            onChange={(e) => setJsonlInput(e.target.value)}
            className="w-full p-3 bg-[#060B16] text-slate-200 rounded-lg font-mono text-xs leading-relaxed border border-slate-800 focus:outline-none focus:border-sky-500"
          />

          <div className="flex items-center justify-between">
            <button
              type="button"
              onClick={() => setJsonlInput(sampleJsonl)}
              className="text-xs text-slate-400 hover:text-slate-200 underline"
            >
              Restore Sample Batch (includes 2 malformed lines)
            </button>
            <button
              type="button"
              onClick={ingestRawLogs}
              disabled={ingestingJsonl}
              className="px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg inline-flex items-center gap-2 transition-colors disabled:opacity-50"
            >
              <FileCode2 className="w-3.5 h-3.5" />
              {ingestingJsonl ? 'Ingesting...' : 'Ingest JSONL Batch'}
            </button>
          </div>

          {quarantined.length > 0 && (
            <div className="pt-2 border-t border-slate-800">
              <div className="text-xs font-semibold text-amber-400 mb-2">
                Recently Quarantined Records ({quarantined.length})
              </div>
              <div className="max-h-28 overflow-y-auto space-y-1.5">
                {quarantined.slice(0, 4).map((q) => (
                  <div
                    key={q.id}
                    className="p-2 bg-amber-950/30 border border-amber-800/60 rounded text-xs font-mono text-amber-200 truncate"
                  >
                    [{q.reason}] {q.raw_line}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
