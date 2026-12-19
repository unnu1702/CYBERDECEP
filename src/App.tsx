import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  Download,
  FileCheck2,
  Globe,
  Menu,
  Play,
  Plus,
  Shield,
  Sliders,
  Terminal,
  X,
} from 'lucide-react';
import type {
  ContextSnapshot,
  DecisionRecord,
  DecoyInteraction,
  LabStateSummary,
  MonitoredWebsite,
  NormalizedEvent,
  PolicyConfig,
  QuarantinedRecord,
  SecurityAlert,
  SelfAuditReport,
  SessionRecord,
  TrafficTimelinePoint,
} from './types/deception';
import { AuditAndArtifacts } from './components/AuditAndArtifacts';
import { EvaluationWorkbench } from './components/EvaluationWorkbench';
import { PolicyContextStudio } from './components/PolicyContextStudio';
import { SecurityAnalyticsOverview } from './components/SecurityAnalyticsOverview';
import { SocOverview } from './components/SocOverview';
import { TrafficProbeLab } from './components/TrafficProbeLab';
import { WebsiteManagementDashboard } from './components/WebsiteManagementDashboard';

type WorkspaceSection =
  | 'overview'
  | 'websites'
  | 'adaptive_engine'
  | 'traffic'
  | 'policy'
  | 'evaluation'
  | 'audit';

interface OverviewPayload {
  summary: LabStateSummary;
  context: ContextSnapshot;
  policyConfig: PolicyConfig;
  sessions: SessionRecord[];
  decisions: DecisionRecord[];
  quarantined: QuarantinedRecord[];
  websites: MonitoredWebsite[];
  recentEvents: NormalizedEvent[];
  alerts: SecurityAlert[];
  decoyInteractions: DecoyInteraction[];
  selfAuditReports: SelfAuditReport[];
  trafficTimeline: TrafficTimelinePoint[];
  sampleJsonl: string;
}

const ANALYTICS_NAV: Array<{
  id: WorkspaceSection;
  label: string;
  breadcrumb: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'overview', label: 'Overview', breadcrumb: 'Security Analytics / Overview', icon: Shield },
  {
    id: 'adaptive_engine',
    label: 'Adaptive Engine',
    breadcrumb: 'Security Analytics / Adaptive Engine',
    icon: Activity,
  },
  {
    id: 'traffic',
    label: 'Traffic & Probe Lab',
    breadcrumb: 'Security Analytics / Traffic & Probe Lab',
    icon: Terminal,
  },
  {
    id: 'policy',
    label: 'Policy & Context',
    breadcrumb: 'Security Analytics / Policy & Context',
    icon: Sliders,
  },
  {
    id: 'evaluation',
    label: 'Evaluation & Ablation',
    breadcrumb: 'Security Analytics / Evaluation',
    icon: BarChart3,
  },
  {
    id: 'audit',
    label: 'Audit & Reports',
    breadcrumb: 'Security Analytics / Audit & Reports',
    icon: FileCheck2,
  },
];

export default function App() {
  const [section, setSection] = useState<WorkspaceSection>('overview');
  const [selectedWebsiteId, setSelectedWebsiteId] = useState<string>('all');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [data, setData] = useState<OverviewPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [runningPipeline, setRunningPipeline] = useState(false);
  const [downloadingZip, setDownloadingZip] = useState(false);
  const [zipError, setZipError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    try {
      const qs =
        selectedWebsiteId !== 'all' ? `?websiteId=${encodeURIComponent(selectedWebsiteId)}` : '';
      const resp = await fetch(`/api/overview${qs}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const payload = (await resp.json()) as OverviewPayload;
      setData(payload);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load platform state');
    } finally {
      setLoading(false);
    }
  }, [selectedWebsiteId]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const handleRunPipeline = async () => {
    setRunningPipeline(true);
    try {
      await fetch('/api/pipeline/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      await loadOverview();
    } finally {
      setRunningPipeline(false);
    }
  };

  const handleDownloadZip = async () => {
    setDownloadingZip(true);
    setZipError(null);
    try {
      const resp = await fetch('/api/export/project-zip');
      if (!resp.ok) throw new Error(`Download failed (HTTP ${resp.status})`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'aegisdecept-offline.zip';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (err) {
      setZipError(
        err instanceof Error
          ? err.message
          : 'Browser blocked the iframe download. Use AI Studio Download or GitHub export.',
      );
    } finally {
      setDownloadingZip(false);
    }
  };

  const handleAckAlert = async (alertId: string) => {
    await fetch(`/api/alerts/${alertId}/ack`, { method: 'POST' });
    await loadOverview();
  };

  const handleRunSelfAudit = async () => {
    await fetch('/api/self-audit/run', { method: 'POST' });
    await loadOverview();
  };

  const activeBreadcrumb =
    section === 'websites'
      ? 'Website Management / Website Links'
      : ANALYTICS_NAV.find((n) => n.id === section)?.breadcrumb || 'Security Analytics';

  const SidebarContent = (
    <div className="flex flex-col h-full justify-between p-4">
      <div className="space-y-6">
        <div className="px-2 pt-1 flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-sky-600/20 border border-sky-500/40 flex items-center justify-center shrink-0">
            <Shield className="w-4 h-4 text-sky-400" />
          </div>
          <span className="text-base font-bold tracking-tight text-slate-100 whitespace-nowrap">
            AegisDecept
          </span>
        </div>

        <div className="space-y-5">
          <div className="space-y-1">
            <div className="px-2.5 pb-1 text-[11px] font-medium text-slate-500">
              Security Analytics
            </div>
            {ANALYTICS_NAV.map((item) => {
              const Icon = item.icon;
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSection(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-2.5 transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-sky-600/15 text-sky-300 border border-sky-500/30'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>

          <div className="space-y-1 pt-2 border-t border-slate-800/80">
            <div className="px-2.5 pb-1 text-[11px] font-medium text-slate-500">
              Website Management
            </div>
            <button
              type="button"
              onClick={() => {
                setSection('websites');
                setMobileMenuOpen(false);
              }}
              className={`w-full px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-2.5 transition-colors whitespace-nowrap ${
                section === 'websites'
                  ? 'bg-sky-600/15 text-sky-300 border border-sky-500/30'
                  : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
              }`}
            >
              <Globe className="w-4 h-4 shrink-0" />
              <span>Monitored Websites</span>
            </button>
          </div>
        </div>
      </div>

      <div className="pt-4 border-t border-slate-800/80 space-y-2">
        <button
          type="button"
          onClick={() => void handleDownloadZip()}
          disabled={downloadingZip}
          className="w-full px-3 py-2.5 bg-[#080E1C] hover:bg-slate-800 border border-slate-700/80 text-slate-200 text-xs font-medium rounded-lg flex items-center justify-center gap-2 transition-colors whitespace-nowrap disabled:opacity-50"
        >
          <Download className="w-3.5 h-3.5 text-sky-400" />
          {downloadingZip ? 'Preparing ZIP...' : 'Download Offline ZIP'}
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#060B16] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 bg-[#0A1120] border-r border-slate-800/90 sticky top-0 h-screen">
        {SidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-64 bg-[#0A1120] border-r border-slate-800 h-full">
            {SidebarContent}
          </div>
          <div
            className="flex-1 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
          />
        </div>
      )}

      {/* Main Viewport */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Breadcrumb Bar */}
        <header className="sticky top-0 z-30 bg-[#060B16]/90 backdrop-blur border-b border-slate-800/90 px-6 py-3.5">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen((v) => !v)}
                className="lg:hidden p-2 rounded-lg border border-slate-800 text-slate-300"
                aria-label="Toggle navigation"
              >
                {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
              </button>
              <div className="text-xs font-medium text-slate-400 truncate">
                {activeBreadcrumb}
              </div>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => setSection('websites')}
                className="px-3.5 py-2 bg-[#0D1526] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
              >
                <Plus className="w-3.5 h-3.5 text-sky-400" />
                Add Website Link
              </button>
              <button
                type="button"
                onClick={() => void handleDownloadZip()}
                disabled={downloadingZip}
                className="px-3.5 py-2 bg-[#0D1526] hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5 text-sky-400" />
                {downloadingZip ? 'Preparing...' : 'Download ZIP'}
              </button>
              <button
                type="button"
                onClick={() => void handleRunPipeline()}
                disabled={runningPipeline}
                className="px-3.5 py-2 bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                {runningPipeline ? 'Evaluating...' : 'Run Selection'}
              </button>
            </div>
          </div>
        </header>

        <main className="flex-1 p-6 max-w-7xl w-full mx-auto space-y-4">
          {zipError && (
            <div className="p-3.5 bg-amber-950/40 border border-amber-700/70 rounded-xl text-xs text-amber-200 flex items-center justify-between gap-3">
              <span>{zipError}</span>
              <button
                type="button"
                onClick={() => setZipError(null)}
                className="text-amber-300 underline shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}
          {loading && !data ? (
            <div className="bg-[#0D1526] border border-slate-800 rounded-xl p-12 text-center text-sm text-slate-400">
              Loading AegisDecept telemetry and website state...
            </div>
          ) : error && !data ? (
            <div className="bg-[#0D1526] border border-rose-800 rounded-xl p-8 text-center space-y-3">
              <p className="text-sm text-rose-400 font-medium">{error}</p>
              <button
                type="button"
                onClick={() => void loadOverview()}
                className="px-4 py-2 bg-sky-600 text-white text-xs font-medium rounded-lg"
              >
                Retry Connection
              </button>
            </div>
          ) : data ? (
            <>
              {section === 'overview' && (
                <SecurityAnalyticsOverview
                  summary={data.summary}
                  websites={data.websites}
                  selectedWebsiteId={selectedWebsiteId}
                  onSelectWebsiteId={setSelectedWebsiteId}
                  recentEvents={data.recentEvents}
                  alerts={data.alerts}
                  decoyInteractions={data.decoyInteractions}
                  selfAuditReports={data.selfAuditReports}
                  trafficTimeline={data.trafficTimeline}
                  onAckAlert={handleAckAlert}
                  onRunSelfAudit={handleRunSelfAudit}
                />
              )}

              {section === 'websites' && (
                <WebsiteManagementDashboard
                  websites={data.websites}
                  availableDecoys={data.context.decoys}
                  onRefresh={loadOverview}
                  onInspectWebsiteAnalytics={(websiteId) => {
                    setSelectedWebsiteId(websiteId);
                    setSection('overview');
                  }}
                />
              )}

              {section === 'adaptive_engine' && (
                <SocOverview
                  summary={data.summary}
                  decisions={data.decisions}
                  sessions={data.sessions}
                  onRunPipeline={handleRunPipeline}
                  isRunningPipeline={runningPipeline}
                />
              )}

              {section === 'traffic' && (
                <TrafficProbeLab
                  sampleJsonl={data.sampleJsonl}
                  quarantined={data.quarantined}
                  onRefresh={loadOverview}
                />
              )}

              {section === 'policy' && (
                <PolicyContextStudio
                  context={data.context}
                  policyConfig={data.policyConfig}
                  sessions={data.sessions}
                  onRefresh={loadOverview}
                />
              )}

              {section === 'evaluation' && (
                <EvaluationWorkbench policyConfig={data.policyConfig} />
              )}

              {section === 'audit' && (
                <AuditAndArtifacts
                  decisions={data.decisions}
                  quarantined={data.quarantined}
                  initialVerification={data.summary.chain_verification}
                  onRefresh={loadOverview}
                />
              )}
            </>
          ) : null}
        </main>
      </div>
    </div>
  );
}
