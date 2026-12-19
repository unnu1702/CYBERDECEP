import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  ExternalLink,
  Globe,
  Link2,
  PauseCircle,
  PlayCircle,
  Plus,
  Send,
  Settings2,
  Shield,
  Trash2,
  WifiOff,
} from 'lucide-react';
import type { DecoyDefinition, MonitoredWebsite } from '../types/deception';

interface WebsiteManagementDashboardProps {
  websites: MonitoredWebsite[];
  availableDecoys: DecoyDefinition[];
  onRefresh: () => Promise<void>;
  onInspectWebsiteAnalytics: (websiteId: string) => void;
}

function formatRelativeTime(iso: string | null): string {
  if (!iso) return 'Never';
  const diffSec = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  return `${diffHr}h ago`;
}

export const WebsiteManagementDashboard: React.FC<WebsiteManagementDashboardProps> = ({
  websites,
  availableDecoys,
  onRefresh,
  onInspectWebsiteAnalytics,
}) => {
  const [selectedSiteId, setSelectedSiteId] = useState<string>(websites[0]?.id || '');
  const [newUrl, setNewUrl] = useState('');
  const [newName, setNewName] = useState('');
  const [newEnv, setNewEnv] = useState<'production_demo' | 'staging' | 'lab'>('production_demo');
  const [saving, setSaving] = useState(false);
  const [testingSiteId, setTestingSiteId] = useState<string | null>(null);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const selectedSite = websites.find((w) => w.id === selectedSiteId) || websites[0] || null;

  const updateWebsite = async (
    id: string,
    patch: Partial<
      Pick<
        MonitoredWebsite,
        'monitoring_enabled' | 'status' | 'environment' | 'event_sources' | 'assigned_decoys'
      >
    >,
    msg?: string,
  ) => {
    setSaving(true);
    setFeedback(null);
    try {
      const resp = await fetch(`/api/websites/${id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      if (resp.ok) {
        await onRefresh();
        if (msg) setFeedback({ ok: true, text: msg });
      }
    } finally {
      setSaving(false);
    }
  };

  const handleAddWebsite = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFeedback(null);
    try {
      const resp = await fetch('/api/websites', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: newUrl,
          name: newName,
          environment: newEnv,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setFeedback({ ok: false, text: data.error || 'Could not register website link.' });
        return;
      }
      setNewUrl('');
      setNewName('');
      setSelectedSiteId(data.website.id);
      setFeedback({
        ok: true,
        text: `Added ${data.website.name} (${data.website.domain}) to active monitoring.`,
      });
      await onRefresh();
    } finally {
      setSaving(false);
    }
  };

  const handleTestEvent = async (site: MonitoredWebsite, mode: 'normal' | 'suspicious') => {
    setTestingSiteId(site.id);
    setFeedback(null);
    try {
      const resp = await fetch(`/api/websites/${site.id}/test-event`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      });
      const data = await resp.json();
      if (resp.ok) {
        if (data.captured) {
          setFeedback({
            ok: true,
            text: `Delivered ${mode} telemetry event for ${site.name}${
              data.decision ? ` · Adaptive policy selected ${data.decision.selected_decoy}` : ''
            }.`,
          });
        } else {
          setFeedback({
            ok: false,
            text: `Event skipped for ${site.name} (${data.reason || 'monitoring paused'}).`,
          });
        }
        await onRefresh();
      }
    } finally {
      setTestingSiteId(null);
    }
  };

  const handleDeleteWebsite = async (site: MonitoredWebsite) => {
    setSaving(true);
    setFeedback(null);
    try {
      const resp = await fetch(`/api/websites/${site.id}`, { method: 'DELETE' });
      if (resp.ok) {
        setFeedback({
          ok: true,
          text: `Disconnected ${site.name} from monitored websites.`,
        });
        await onRefresh();
      }
    } finally {
      setSaving(false);
    }
  };

  const toggleSource = (
    site: MonitoredWebsite,
    key: keyof MonitoredWebsite['event_sources'],
  ) => {
    void updateWebsite(
      site.id,
      {
        event_sources: {
          ...site.event_sources,
          [key]: !site.event_sources[key],
        },
      },
      `Updated collector configuration for ${site.name}.`,
    );
  };

  const toggleDecoy = (site: MonitoredWebsite, decoyId: string) => {
    const exists = site.assigned_decoys.includes(decoyId);
    const nextDecoys = exists
      ? site.assigned_decoys.filter((d) => d !== decoyId)
      : [...site.assigned_decoys, decoyId];
    void updateWebsite(
      site.id,
      { assigned_decoys: nextDecoys },
      `Updated assigned decoys for ${site.name}.`,
    );
  };

  const integrationSnippet = selectedSite
    ? `// Add to your separate website (${selectedSite.domain})
fetch('http://localhost:3000/api/ingest/site', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'x-aegis-key': '${selectedSite.integration_key}',
  },
  body: JSON.stringify({
    path: window.location.pathname,
    event_type: 'page_access',
    auth_outcome: 'none', // 'none' | 'failed' | 'success'
  }),
});`
    : '';

  const copySnippet = async () => {
    if (!integrationSnippet) return;
    await navigator.clipboard.writeText(integrationSnippet);
    setCopiedSnippet(true);
    setTimeout(() => setCopiedSnippet(false), 1800);
  };

  return (
    <div className="space-y-6">
      {/* Add Website Link Section */}
      <form
        onSubmit={handleAddWebsite}
        className="bg-[#0D1526] border border-slate-800 rounded-xl p-6 space-y-4"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Add Website Link to Monitor
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Enter the URL of any external or separate local website to register it, generate an integration key, and assign adaptive decoys.
            </p>
          </div>
          <span className="text-xs font-mono text-sky-400 whitespace-nowrap shrink-0">
            {websites.length} website(s) registered
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 text-xs">
          <label className="lg:col-span-5 space-y-1.5">
            <span className="font-medium text-slate-300">Website URL / Link</span>
            <div className="relative">
              <Link2 className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                required
                value={newUrl}
                onChange={(e) => setNewUrl(e.target.value)}
                placeholder="https://my-website.com or http://localhost:4000"
                className="w-full pl-9 pr-3 py-2.5 bg-[#080E1C] border border-slate-700/80 rounded-lg font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
              />
            </div>
          </label>

          <label className="lg:col-span-3 space-y-1.5">
            <span className="font-medium text-slate-300">Display Name (Optional)</span>
            <input
              type="text"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="e.g. Storefront Portal"
              className="w-full px-3 py-2.5 bg-[#080E1C] border border-slate-700/80 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
            />
          </label>

          <label className="lg:col-span-2 space-y-1.5">
            <span className="font-medium text-slate-300">Environment</span>
            <select
              value={newEnv}
              onChange={(e) =>
                setNewEnv(e.target.value as 'production_demo' | 'staging' | 'lab')
              }
              className="w-full px-3 py-2.5 bg-[#080E1C] border border-slate-700/80 rounded-lg text-slate-100 focus:outline-none focus:border-sky-500"
            >
              <option value="production_demo">Production</option>
              <option value="staging">Staging</option>
              <option value="lab">Local / Lab</option>
            </select>
          </label>

          <div className="lg:col-span-2 flex items-end">
            <button
              type="submit"
              disabled={saving}
              className="w-full py-2.5 px-4 bg-sky-600 hover:bg-sky-500 text-white font-medium rounded-lg inline-flex items-center justify-center gap-1.5 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Plus className="w-4 h-4" />
              Add Website
            </button>
          </div>
        </div>
      </form>

      {feedback && (
        <div
          className={`p-3.5 rounded-xl text-xs flex items-center gap-2 border ${
            feedback.ok
              ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-200'
              : 'bg-amber-950/40 border-amber-800/70 text-amber-200'
          }`}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{feedback.text}</span>
        </div>
      )}

      {/* Monitored Websites Inventory Table */}
      <div className="bg-[#0D1526] border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Monitored Websites</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Select a row to copy its monitoring snippet, send verification traffic, or configure assigned decoys.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-[#080E1C] text-slate-400 font-medium">
                <th className="py-3 px-5">Website & Link</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Monitoring</th>
                <th className="py-3 px-4">Health</th>
                <th className="py-3 px-4 text-right">Events</th>
                <th className="py-3 px-4 text-right">Last Event</th>
                <th className="py-3 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {websites.map((site) => {
                const isSelected = selectedSite?.id === site.id;
                const safeHref =
                  site.domain.startsWith('http://') || site.domain.startsWith('https://')
                    ? site.domain
                    : undefined;
                return (
                  <tr
                    key={site.id}
                    onClick={() => setSelectedSiteId(site.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-sky-950/35' : 'hover:bg-slate-800/35'
                    }`}
                  >
                    <td className="py-3.5 px-5">
                      <div className="flex items-center gap-2.5">
                        <Globe className="w-4 h-4 text-sky-400 shrink-0" />
                        <div className="min-w-0">
                          <div className="font-semibold text-slate-100">{site.name}</div>
                          <div className="flex items-center gap-1.5 font-mono text-slate-400 mt-0.5">
                            <span className="truncate max-w-[240px]">{site.domain}</span>
                            {safeHref && (
                              <a
                                href={safeHref}
                                target="_blank"
                                rel="noopener noreferrer"
                                onClick={(e) => e.stopPropagation()}
                                className="text-sky-400 hover:text-sky-300"
                                title="Open website link"
                              >
                                <ExternalLink className="w-3 h-3" />
                              </a>
                            )}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      {site.status === 'online' ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Online
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 font-medium text-slate-400">
                          <WifiOff className="w-3.5 h-3.5" />
                          Offline
                        </span>
                      )}
                    </td>
                    <td
                      className="py-3.5 px-4 whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        disabled={saving}
                        onClick={() =>
                          void updateWebsite(
                            site.id,
                            { monitoring_enabled: !site.monitoring_enabled },
                            `${site.name} monitoring ${
                              !site.monitoring_enabled ? 'activated' : 'paused'
                            }.`,
                          )
                        }
                        className={`px-2.5 py-1 rounded-md font-medium inline-flex items-center gap-1.5 border transition-colors ${
                          site.monitoring_enabled
                            ? 'bg-emerald-950/60 border-emerald-700/70 text-emerald-300 hover:bg-emerald-900/60'
                            : 'bg-slate-800/80 border-slate-700 text-slate-300 hover:bg-slate-700/80'
                        }`}
                      >
                        {site.monitoring_enabled ? (
                          <>
                            <PlayCircle className="w-3.5 h-3.5" />
                            Active
                          </>
                        ) : (
                          <>
                            <PauseCircle className="w-3.5 h-3.5" />
                            Paused
                          </>
                        )}
                      </button>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      {site.health === 'healthy' ? (
                        <span className="text-emerald-400 font-medium">Healthy</span>
                      ) : site.health === 'warning' ? (
                        <span className="inline-flex items-center gap-1 text-amber-400 font-medium">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Warning
                        </span>
                      ) : (
                        <span className="text-rose-400 font-medium">Degraded</span>
                      )}
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-200">
                      {site.total_events_collected}
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {formatRelativeTime(site.last_event_at)}
                    </td>
                    <td
                      className="py-3.5 px-5 text-right whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          disabled={testingSiteId === site.id}
                          onClick={() => void handleTestEvent(site, 'suspicious')}
                          className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md font-medium inline-flex items-center gap-1"
                        >
                          <Send className="w-3 h-3 text-sky-400" />
                          Test Event
                        </button>
                        <button
                          type="button"
                          onClick={() => onInspectWebsiteAnalytics(site.id)}
                          className="text-sky-400 hover:text-sky-300 font-medium px-1.5"
                        >
                          Analytics
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteWebsite(site)}
                          className="text-slate-400 hover:text-rose-400 p-1"
                          title="Remove website"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
              {websites.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-400">
                    No websites registered yet. Paste a website link above to start monitoring.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Selected Website Integration Snippet + Decoy Assignment */}
      {selectedSite && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3.5">
              <div className="flex items-center gap-2">
                <Settings2 className="w-4 h-4 text-sky-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  Connect Separate Website — {selectedSite.name}
                </h3>
              </div>
              <button
                type="button"
                onClick={() =>
                  void updateWebsite(
                    selectedSite.id,
                    { status: selectedSite.status === 'online' ? 'offline' : 'online' },
                    `Marked ${selectedSite.name} as ${
                      selectedSite.status === 'online' ? 'offline' : 'online'
                    }.`,
                  )
                }
                className="px-3 py-1.5 bg-[#080E1C] border border-slate-700 hover:border-slate-600 rounded-lg text-xs font-medium text-slate-200"
              >
                Set {selectedSite.status === 'online' ? 'Offline' : 'Online'}
              </button>
            </div>

            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Monitoring Webhook Snippet</span>
                <button
                  type="button"
                  onClick={copySnippet}
                  className="text-sky-400 hover:text-sky-300 inline-flex items-center gap-1 font-medium"
                >
                  <Copy className="w-3.5 h-3.5" />
                  {copiedSnippet ? 'Copied' : 'Copy Snippet'}
                </button>
              </div>
              <pre className="p-3.5 bg-[#060B16] border border-slate-800 rounded-lg font-mono text-[11px] text-slate-200 overflow-x-auto leading-relaxed">
                <code>{integrationSnippet}</code>
              </pre>
            </div>

            <div className="space-y-2 text-xs">
              <div className="font-medium text-slate-300">Event Collectors</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {(
                  [
                    ['web_middleware', 'Web Middleware'],
                    ['auth_logs', 'Auth & Login Logs'],
                    ['api_gateway', 'API Gateway'],
                    ['decoy_telemetry', 'Decoy Telemetry'],
                  ] as const
                ).map(([key, label]) => (
                  <label
                    key={key}
                    className="flex items-center justify-between p-2.5 bg-[#080E1C] border border-slate-800 rounded-lg cursor-pointer hover:border-slate-700"
                  >
                    <span className="text-slate-200">{label}</span>
                    <input
                      type="checkbox"
                      checked={selectedSite.event_sources[key]}
                      onChange={() => toggleSource(selectedSite, key)}
                      className="accent-sky-500 w-4 h-4"
                    />
                  </label>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3.5">
              <div className="flex items-center gap-2">
                <Shield className="w-4 h-4 text-sky-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  Assigned Isolated Decoys — {selectedSite.name}
                </h3>
              </div>
              <button
                type="button"
                disabled={testingSiteId === selectedSite.id}
                onClick={() => void handleTestEvent(selectedSite, 'normal')}
                className="px-3 py-1.5 bg-[#080E1C] border border-slate-700 hover:border-slate-600 rounded-lg text-xs font-medium text-slate-200"
              >
                Ping Heartbeat
              </button>
            </div>

            <div className="space-y-2.5 text-xs">
              {availableDecoys.map((decoy) => {
                const assigned = selectedSite.assigned_decoys.includes(decoy.id);
                return (
                  <label
                    key={decoy.id}
                    className={`flex items-center justify-between p-3 border rounded-lg cursor-pointer transition-colors ${
                      assigned
                        ? 'border-sky-500/60 bg-sky-950/30'
                        : 'border-slate-800 bg-[#080E1C] hover:border-slate-700'
                    }`}
                  >
                    <div>
                      <div className="font-semibold text-slate-100">
                        {decoy.name}{' '}
                        <span className="font-mono font-normal text-slate-400">({decoy.id})</span>
                      </div>
                      <div className="text-slate-400 mt-0.5 font-mono">
                        Tier: {decoy.tier} · Port: {decoy.port_binding} ·{' '}
                        {decoy.healthy ? 'Healthy' : 'Unhealthy'}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={assigned}
                      onChange={() => toggleDecoy(selectedSite, decoy.id)}
                      className="accent-sky-500 w-4 h-4"
                    />
                  </label>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
