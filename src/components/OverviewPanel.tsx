import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Clock,
  Cpu,
  Download,
  Gauge,
  Link2,
  MailWarning,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type { QuotaStats, RiskSeverity, ScanHistoryItem } from '../types/security';
import { getSeverityMeta, SeverityText } from './SeverityBadge';

interface OverviewPanelProps {
  history: ScanHistoryItem[];
  quota: QuotaStats | null;
  totalRegisteredUsers?: number | null;
  userName?: string | null;
  searchFilter?: string;
  onNavigate: (tab: 'overview' | 'url' | 'phishing' | 'assistant' | 'reports' | 'settings') => void;
  onClearHistory: () => void;
  onExportHistory: () => void;
}

const SEVERITY_BUCKETS: Array<{ key: RiskSeverity; label: string }> = [
  { key: 'safe', label: 'Safe' },
  { key: 'low', label: 'Low' },
  { key: 'medium', label: 'Medium' },
  { key: 'high', label: 'High' },
  { key: 'critical', label: 'Critical' },
];

export function OverviewPanel({
  history,
  quota,
  totalRegisteredUsers = null,
  userName = null,
  searchFilter = '',
  onNavigate,
  onClearHistory,
  onExportHistory,
}: OverviewPanelProps) {
  const [localSearch, setLocalSearch] = useState('');
  const [filter, setFilter] = useState<'all' | 'url' | 'phishing' | 'flagged'>('all');
  const [chartMode, setChartMode] = useState<'severity' | 'quota'>('severity');
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);

  const effectiveSearch = (localSearch || searchFilter).trim().toLowerCase();

  const filteredHistory = useMemo(() => {
    return history.filter((item) => {
      if (filter === 'url' && item.type !== 'url') return false;
      if (filter === 'phishing' && item.type !== 'phishing') return false;
      if (filter === 'flagged' && item.riskScore < 25) return false;
      if (effectiveSearch) {
        return (
          item.target.toLowerCase().includes(effectiveSearch) ||
          item.verdict.toLowerCase().includes(effectiveSearch) ||
          item.summary.toLowerCase().includes(effectiveSearch)
        );
      }
      return true;
    });
  }, [history, filter, effectiveSearch]);

  const flaggedCount = history.filter((h) => h.riskScore >= 25).length;
  const highCriticalCount = history.filter((h) => h.riskScore >= 50).length;
  const safeCount = history.filter((h) => h.riskScore < 25).length;
  const avgRiskScore =
    history.length > 0
      ? Math.round(history.reduce((sum, item) => sum + item.riskScore, 0) / history.length)
      : 0;

  const urlScanCount = history.filter((h) => h.type === 'url').length;
  const phishingScanCount = history.filter((h) => h.type === 'phishing').length;
  const moderateCount = history.filter((h) => h.riskScore >= 25 && h.riskScore < 50).length;

  // Bar Chart data strictly from real session scans or real backend quota counters
  const barData = useMemo(() => {
    if (chartMode === 'severity') {
      const total = history.length || 1;
      const items = SEVERITY_BUCKETS.map(({ key, label }) => {
        const count = history.filter((h) => h.severity === key).length;
        const pct = history.length === 0 ? 0 : Math.round((count / total) * 100);
        return { label, count, pct };
      });
      const maxPct = Math.max(...items.map((i) => i.pct), 0);
      return items.map((item) => ({
        ...item,
        isPeak: maxPct > 0 && item.pct === maxPct,
      }));
    }

    const gem = quota?.geminiCalls ?? 0;
    const cache = quota?.cacheHits ?? 0;
    const fallback = quota?.ruleFallbackCalls ?? 0;
    const ruleOnly = quota?.ruleOnlyCalls ?? 0;
    const sum = gem + cache + fallback + ruleOnly;
    const total = sum || 1;
    const items = [
      { label: 'Gemini', count: gem },
      { label: 'Cache', count: cache },
      { label: 'Fallback', count: fallback },
      { label: 'Rule-Only', count: ruleOnly },
    ].map((entry) => ({
      ...entry,
      pct: sum === 0 ? 0 : Math.round((entry.count / total) * 100),
    }));
    const maxPct = Math.max(...items.map((i) => i.pct), 0);
    return items.map((item) => ({
      ...item,
      isPeak: maxPct > 0 && item.pct === maxPct,
    }));
  }, [chartMode, history, quota]);

  // Line chart chronological series (latest 16 real scans)
  const chartPoints = useMemo(() => {
    return [...history].slice(0, 16).reverse();
  }, [history]);

  const svgWidth = 600;
  const svgHeight = 200;
  const padX = 28;
  const padY = 18;
  const plotW = svgWidth - padX * 2;
  const plotH = svgHeight - padY * 2;

  const computedPoints = useMemo(() => {
    if (chartPoints.length === 0) return [];
    if (chartPoints.length === 1) {
      const p = chartPoints[0];
      return [
        {
          x: padX + plotW / 2,
          y: padY + plotH - (p.riskScore / 100) * plotH,
          item: p,
        },
      ];
    }
    return chartPoints.map((item, idx) => {
      const x = padX + (idx / (chartPoints.length - 1)) * plotW;
      const y = padY + plotH - (item.riskScore / 100) * plotH;
      return { x, y, item };
    });
  }, [chartPoints, plotH, plotW]);

  const linePath = useMemo(() => {
    if (computedPoints.length === 0) return '';
    return computedPoints.map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`).join(' ');
  }, [computedPoints]);

  const areaPath = useMemo(() => {
    if (computedPoints.length < 2) return '';
    const first = computedPoints[0];
    const last = computedPoints[computedPoints.length - 1];
    const baseline = padY + plotH;
    return `${linePath} L ${last.x.toFixed(1)} ${baseline} L ${first.x.toFixed(1)} ${baseline} Z`;
  }, [computedPoints, linePath, plotH]);

  const activePoint =
    hoveredIndex !== null && computedPoints[hoveredIndex]
      ? computedPoints[hoveredIndex]
      : computedPoints[computedPoints.length - 1] ?? null;

  // Real alerts & timeline items
  const timelineAlerts = useMemo(() => {
    const items: Array<{
      id: string;
      title: string;
      detail: string;
      time: string;
      tone: 'critical' | 'warning' | 'success' | 'neutral';
    }> = [];

    if (quota?.cooldownActive) {
      items.push({
        id: 'quota-cooldown',
        title: 'AI Quota Cooldown Active',
        detail: `Rule-based fallback active for ${quota.cooldownRemainingSec}s to preserve free-tier quota.`,
        time: 'Live',
        tone: 'warning',
      });
    } else if (quota && !quota.aiConfigured) {
      items.push({
        id: 'no-key-notice',
        title: 'Local Deterministic Mode',
        detail: 'Running local rule-based analysis engine (no server Gemini key detected).',
        time: 'Active',
        tone: 'neutral',
      });
    } else if (quota) {
      items.push({
        id: 'quota-guard',
        title: 'Free-Tier Quota Guard Nominal',
        detail: `${quota.cacheHits} cache hit${quota.cacheHits === 1 ? '' : 's'} saved · ${quota.rpmUsed}/${quota.rpmLimit} calls/min used.`,
        time: 'Live',
        tone: 'success',
      });
    }

    for (const scan of history.slice(0, 5)) {
      const tone =
        scan.severity === 'critical' || scan.severity === 'high'
          ? 'critical'
          : scan.severity === 'medium'
            ? 'warning'
            : 'success';
      items.push({
        id: `tl-${scan.id}`,
        title: `${scan.type === 'url' ? 'URL' : 'Message'} · ${scan.verdict}`,
        detail: scan.target,
        time: new Date(scan.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        tone,
      });
    }

    return items;
  }, [history, quota]);

  return (
    <div className="space-y-5 animate-panel-enter">
      {/* Top Action Header */}
      <section className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-white">
            Security Operations Overview
          </h1>
          <p className="text-sm text-[#A1A1B5]">
            {userName ? `Signed in as ${userName} · ` : ''}
            Live session metrics from URL inspections, phishing & email triage
            {totalRegisteredUsers !== null ? (
              <span className="font-mono tabular-nums text-[#A855F7]">
                {` · ${totalRegisteredUsers} registered user${totalRegisteredUsers === 1 ? '' : 's'}`}
              </span>
            ) : null}
            .
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('url')}
            className="cs-btn-primary inline-flex items-center justify-center gap-2 min-h-[42px] px-4 py-2 text-sm font-medium whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Link2 className="w-4 h-4" aria-hidden="true" />
            <span>Analyze URL</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('phishing')}
            className="cs-btn-secondary inline-flex items-center justify-center gap-2 min-h-[42px] px-4 py-2 text-sm font-medium whitespace-nowrap shrink-0 cursor-pointer"
          >
            <MailWarning className="w-4 h-4 text-[#A855F7]" aria-hidden="true" />
            <span>Email & Phishing</span>
          </button>
        </div>
      </section>

      {/* ROW 1: 4 Compact Stat Cards (Left 6 cols) + Large Purple Analytics Bar Chart (Right 6 cols) */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* 2x2 Compact Security Statistic Cards */}
        <div className="xl:col-span-6 grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="cs-card cs-card-hover p-5 flex flex-col justify-between gap-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="flex items-center justify-center w-8 h-8 rounded-lg bg-[#8B5CF6]/15 border border-[#8B5CF6]/30 text-[#A855F7]">
                  <Activity className="w-4 h-4" aria-hidden="true" />
                </span>
                <span className="text-xs font-medium text-[#A1A1B5]">Total Session Scans</span>
              </div>
              <span className="text-[11px] font-mono tabular-nums text-emerald-400">
                {safeCount} safe
              </span>
            </div>
            <div>
              <p className="text-3xl font-semibold font-mono tabular-nums text-white">
                {history.length}
              </p>
              <p className="text-xs text-[#A1A1B5] mt-1 font-mono tabular-nums">
                {urlScanCount} URLs · {phishingScanCount} Messages
              </p>
            </div>
          </div>

          <div className="cs-card cs-card-hover p-5 flex flex-col justify-between gap-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="flex items-center justify-center w-8 h-8 rounded-lg bg-red-500/10 border border-red-500/25 text-red-400">
                  <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                </span>
                <span className="text-xs font-medium text-[#A1A1B5]">Flagged Detections</span>
              </div>
              <span className="text-[11px] font-mono tabular-nums text-red-400">
                {highCriticalCount} high+
              </span>
            </div>
            <div>
              <p className="text-3xl font-semibold font-mono tabular-nums text-white">
                {flaggedCount}
              </p>
              <p className="text-xs text-[#A1A1B5] mt-1 font-mono tabular-nums">
                {moderateCount} moderate · {highCriticalCount} high/critical
              </p>
            </div>
          </div>

          <div className="cs-card cs-card-hover p-5 flex flex-col justify-between gap-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="flex items-center justify-center w-8 h-8 rounded-lg bg-[#A855F7]/15 border border-[#A855F7]/30 text-[#A855F7]">
                  <Cpu className="w-4 h-4" aria-hidden="true" />
                </span>
                <span className="text-xs font-medium text-[#A1A1B5]">Gemini AI & Cache</span>
              </div>
              <span className="text-[11px] font-mono tabular-nums text-emerald-400">
                {quota?.cacheHits ?? 0} saved
              </span>
            </div>
            <div>
              <p className="text-3xl font-semibold font-mono tabular-nums text-white">
                {quota?.geminiCalls ?? 0}
              </p>
              <p className="text-xs text-[#A1A1B5] mt-1 font-mono tabular-nums">
                {quota ? `${quota.rpmUsed}/${quota.rpmLimit} per-min cap` : 'Server ready'}
              </p>
            </div>
          </div>

          <div className="cs-card cs-card-hover p-5 flex flex-col justify-between gap-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="flex items-center justify-center w-8 h-8 rounded-lg bg-amber-500/10 border border-amber-500/25 text-amber-400">
                  <Gauge className="w-4 h-4" aria-hidden="true" />
                </span>
                <span className="text-xs font-medium text-[#A1A1B5]">Avg Risk & Fallbacks</span>
              </div>
              <span className="text-[11px] font-mono tabular-nums text-[#A1A1B5]">
                {(quota?.ruleFallbackCalls ?? 0) + (quota?.ruleOnlyCalls ?? 0)} rules
              </span>
            </div>
            <div>
              <p className="text-3xl font-semibold font-mono tabular-nums text-white">
                {avgRiskScore}
                <span className="text-sm font-normal text-[#A1A1B5]">/100</span>
              </p>
              <p className="text-xs text-[#A1A1B5] mt-1">
                {quota?.cooldownActive
                  ? `Cooldown ${quota.cooldownRemainingSec}s`
                  : quota?.aiConfigured
                    ? 'AI + Fallback Armed'
                    : 'Local Rule Engine'}
              </p>
            </div>
          </div>
        </div>

        {/* Large Purple Analytics Bar Chart */}
        <div className="xl:col-span-6 cs-card p-5 flex flex-col justify-between gap-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">
                {chartMode === 'severity' ? 'Risk Severity Distribution' : 'Engine Quota Efficiency'}
              </h2>
              <p className="text-xs text-[#A1A1B5] mt-0.5">
                {chartMode === 'severity'
                  ? 'Real session scans grouped by severity tier'
                  : 'Actual Gemini calls, cache hits, and rule fallbacks'}
              </p>
            </div>

            <div className="flex items-center gap-1 p-1 bg-[#080810] border border-[#8B5CF6]/20 rounded-xl">
              <button
                type="button"
                onClick={() => setChartMode('severity')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                  chartMode === 'severity'
                    ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                    : 'text-[#A1A1B5] hover:text-white'
                }`}
              >
                Severity
              </button>
              <button
                type="button"
                onClick={() => setChartMode('quota')}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                  chartMode === 'quota'
                    ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                    : 'text-[#A1A1B5] hover:text-white'
                }`}
              >
                Quota Split
              </button>
            </div>
          </div>

          <div className="relative pt-3">
            <div
              className="grid gap-3 items-end h-44"
              style={{ gridTemplateColumns: `repeat(${barData.length}, minmax(0, 1fr))` }}
            >
              {barData.map((bar) => (
                <div key={bar.label} className="flex flex-col items-center justify-end h-full gap-2">
                  <div className="relative w-full h-32 flex items-end justify-center">
                    <div
                      className={`w-full max-w-[56px] rounded-xl transition-all duration-500 flex flex-col items-center justify-end pb-2 border ${
                        bar.pct === 0
                          ? 'h-6 bg-[#151522]/80 border-[#8B5CF6]/15'
                          : bar.isPeak
                            ? 'bg-gradient-to-t from-[#8B5CF6]/35 via-[#A855F7]/20 to-amber-400/10 border-[#A855F7]/80 shadow-[0_0_24px_-6px_rgba(168,85,247,0.65)]'
                            : 'bg-gradient-to-t from-[#8B5CF6]/25 to-[#151522]/60 border-[#8B5CF6]/40'
                      }`}
                      style={{ height: bar.pct === 0 ? '26px' : `${Math.max(26, bar.pct)}%` }}
                    >
                      <span className="text-[11px] font-mono tabular-nums font-semibold text-white">
                        {bar.pct}%
                      </span>
                    </div>
                  </div>
                  <div className="text-center">
                    <div className="text-xs font-medium text-white">{bar.label}</div>
                    <div className="text-[11px] font-mono tabular-nums text-[#A1A1B5]">
                      {bar.count}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* ROW 2: Recent Security Events (Left 5 cols) + Purple Glowing Activity Line Chart (Right 7 cols) */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Recent Security Events Panel */}
        <div className="xl:col-span-5 cs-card flex flex-col overflow-hidden">
          <div className="p-5 border-b border-[#8B5CF6]/15 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-white">Recent Security Events</h2>
                <p className="text-xs text-[#A1A1B5] mt-0.5">
                  Real session audit feed · Stored locally
                </p>
              </div>
              {history.length > 0 && (
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={onExportHistory}
                    aria-label="Export JSON report"
                    className="cs-btn-secondary p-2 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={onClearHistory}
                    aria-label="Clear scan history"
                    className="p-2 text-red-400 bg-[#151522] border border-[#8B5CF6]/15 hover:border-red-500/40 rounded-lg transition-colors cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>

            {history.length > 0 && (
              <div className="flex flex-col gap-2">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-[#A1A1B5] absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
                  <input
                    type="text"
                    value={localSearch}
                    onChange={(e) => setLocalSearch(e.target.value)}
                    placeholder="Filter events by target or verdict..."
                    aria-label="Filter recent security events"
                    className="cs-input w-full pl-8 pr-3 py-2 text-xs"
                  />
                </div>
                <div className="flex items-center gap-1 p-1 bg-[#080810] border border-[#8B5CF6]/15 rounded-xl overflow-x-auto">
                  {(['all', 'url', 'phishing', 'flagged'] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => setFilter(tab)}
                      className={`flex-1 px-2.5 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                        filter === tab
                          ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                          : 'text-[#A1A1B5] hover:text-white'
                      }`}
                    >
                      {tab === 'all' ? 'All' : tab === 'url' ? 'URLs' : tab === 'phishing' ? 'Messages' : 'Flagged'}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="flex-1 divide-y divide-[#8B5CF6]/10 max-h-[290px] overflow-y-auto">
            {filteredHistory.length === 0 ? (
              <div className="p-8 text-center space-y-3">
                <p className="text-sm font-medium text-white">
                  {history.length === 0 ? 'No security events recorded yet' : 'No matching events'}
                </p>
                <p className="text-xs text-[#A1A1B5]">
                  {history.length === 0
                    ? 'Inspect a URL or phishing email to populate live security event logs.'
                    : 'Clear your filter to view all recorded events.'}
                </p>
                {history.length === 0 && (
                  <button
                    type="button"
                    onClick={() => onNavigate('url')}
                    className="cs-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium cursor-pointer"
                  >
                    Run First Scan
                  </button>
                )}
              </div>
            ) : (
              filteredHistory.map((item) => {
                const meta = getSeverityMeta(item.severity);
                return (
                  <div
                    key={item.id}
                    className="px-5 py-3.5 hover:bg-[#151522]/80 transition-colors flex items-start justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-2 text-xs">
                        <span className={`w-2 h-2 rounded-full shrink-0 ${meta.dotClass}`} aria-hidden="true" />
                        <span className="font-medium text-white truncate">{item.verdict}</span>
                      </div>
                      <p className="text-xs font-mono text-[#A1A1B5] truncate pl-4">
                        {item.target}
                      </p>
                      <div className="flex items-center gap-2 pl-4 text-[11px] text-[#71718A]">
                        <span>{item.type === 'url' ? 'URL Analyzer' : 'Phishing / Email'}</span>
                        <span aria-hidden="true">·</span>
                        <span>{new Date(item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <span className="text-xs font-mono tabular-nums font-semibold text-[#A855F7]">
                        {item.riskScore}/100
                      </span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Purple Glowing Activity Line Chart */}
        <div className="xl:col-span-7 cs-card p-5 flex flex-col justify-between gap-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">Risk Activity Telemetry</h2>
              <p className="text-xs text-[#A1A1B5] mt-0.5">
                {computedPoints.length > 0
                  ? `Latest ${computedPoints.length} verified scan${computedPoints.length === 1 ? '' : 's'} (0–100 risk index)`
                  : 'Zero-baseline ready — real risk trajectory populates as scans complete'}
              </p>
            </div>

            {activePoint && (
              <div className="cs-panel px-3 py-1.5 text-right">
                <div className="text-xs font-mono tabular-nums text-[#A855F7] font-semibold">
                  {activePoint.item.riskScore}/100 · {activePoint.item.severity.toUpperCase()}
                </div>
                <div className="text-[11px] text-[#A1A1B5] max-w-[200px] truncate">
                  {activePoint.item.target}
                </div>
              </div>
            )}
          </div>

          <div className="relative w-full">
            <svg
              viewBox={`0 0 ${svgWidth} ${svgHeight}`}
              className="w-full h-52 overflow-visible"
              role="img"
              aria-label="Purple glowing activity line chart of session risk scores"
            >
              <defs>
                <linearGradient id="csPurpleArea" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#8B5CF6" stopOpacity="0.48" />
                  <stop offset="70%" stopColor="#A855F7" stopOpacity="0.12" />
                  <stop offset="100%" stopColor="#8B5CF6" stopOpacity="0" />
                </linearGradient>
                <filter id="csPurpleGlow" x="-20%" y="-20%" width="140%" height="140%">
                  <feGaussianBlur stdDeviation="3.5" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              {[0, 25, 50, 75, 100].map((val) => {
                const y = padY + plotH - (val / 100) * plotH;
                return (
                  <g key={val}>
                    <line
                      x1={padX}
                      y1={y}
                      x2={svgWidth - padX}
                      y2={y}
                      stroke="rgba(139, 92, 246, 0.14)"
                      strokeDasharray="4 4"
                      strokeWidth="1"
                    />
                    <text x={2} y={y + 4} className="fill-[#71718A] text-[10px] font-mono tabular-nums">
                      {val}
                    </text>
                  </g>
                );
              })}

              {computedPoints.length === 0 && (
                <line
                  x1={padX}
                  y1={padY + plotH}
                  x2={svgWidth - padX}
                  y2={padY + plotH}
                  stroke="#8B5CF6"
                  strokeOpacity="0.35"
                  strokeWidth="2"
                />
              )}

              {areaPath && <path d={areaPath} fill="url(#csPurpleArea)" />}

              {linePath && (
                <path
                  d={linePath}
                  fill="none"
                  stroke="#A855F7"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  filter="url(#csPurpleGlow)"
                />
              )}

              {computedPoints.map((pt, idx) => {
                const isActive = activePoint?.item.id === pt.item.id;
                return (
                  <g
                    key={pt.item.id}
                    onMouseEnter={() => setHoveredIndex(idx)}
                    onMouseLeave={() => setHoveredIndex(null)}
                    className="cursor-pointer"
                  >
                    {isActive && (
                      <line
                        x1={pt.x}
                        y1={padY}
                        x2={pt.x}
                        y2={padY + plotH}
                        stroke="#A855F7"
                        strokeOpacity="0.45"
                        strokeDasharray="3 3"
                        strokeWidth="1"
                      />
                    )}
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={isActive ? 6 : 4}
                      fill={isActive ? '#FFFFFF' : '#8B5CF6'}
                      stroke="#A855F7"
                      strokeWidth="2"
                    />
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      </section>

      {/* ROW 3: Threat Detection & Risk Distribution (Left 6 cols) + Security Alerts & Activity Timeline (Right 6 cols) */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Threat Detection & Risk Distribution Panel */}
        <div className="xl:col-span-6 cs-card p-5 space-y-5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">Threat Detection & Risk Distribution</h2>
              <p className="text-xs text-[#A1A1B5] mt-0.5">
                Channel coverage and risk tier breakdown across current session
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('reports')}
              className="text-xs font-medium text-[#A855F7] hover:underline whitespace-nowrap cursor-pointer"
            >
              Open Reports
            </button>
          </div>

          <div className="space-y-4">
            {[
              {
                label: 'Critical & High Risk',
                count: highCriticalCount,
                pct: history.length ? Math.round((highCriticalCount / history.length) * 100) : 0,
                bar: 'bg-gradient-to-r from-red-500 to-fuchsia-500',
                text: 'text-red-400',
              },
              {
                label: 'Moderate Risk',
                count: moderateCount,
                pct: history.length ? Math.round((moderateCount / history.length) * 100) : 0,
                bar: 'bg-gradient-to-r from-amber-500 to-violet-500',
                text: 'text-amber-400',
              },
              {
                label: 'Low Risk & Nominal',
                count: safeCount,
                pct: history.length ? Math.round((safeCount / history.length) * 100) : 0,
                bar: 'bg-gradient-to-r from-emerald-500 to-[#8B5CF6]',
                text: 'text-emerald-400',
              },
            ].map((row) => (
              <div key={row.label} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-white font-medium">{row.label}</span>
                  <span className={`font-mono tabular-nums ${row.text}`}>
                    {row.count} ({row.pct}%)
                  </span>
                </div>
                <div className="w-full h-2 bg-[#080810] border border-[#8B5CF6]/15 rounded-full overflow-hidden">
                  <div
                    className={`h-full transition-all duration-500 ${row.bar}`}
                    style={{ width: `${row.pct}%` }}
                  />
                </div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-2 gap-3 pt-2 border-t border-[#8B5CF6]/15">
            <div className="cs-panel p-3.5">
              <div className="text-xs text-[#A1A1B5]">URL Analyzer Scans</div>
              <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-white">
                {urlScanCount}
              </div>
            </div>
            <div className="cs-panel p-3.5">
              <div className="text-xs text-[#A1A1B5]">Phishing / Email Scans</div>
              <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-white">
                {phishingScanCount}
              </div>
            </div>
          </div>
        </div>

        {/* Security Alerts & Activity Timeline */}
        <div className="xl:col-span-6 cs-card p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">Security Alerts & Activity Timeline</h2>
              <p className="text-xs text-[#A1A1B5] mt-0.5">
                Real-time defensive events, quota safeguards, and recent detections
              </p>
            </div>
            <Clock className="w-4 h-4 text-[#8B5CF6]" aria-hidden="true" />
          </div>

          <div className="space-y-3 max-h-[260px] overflow-y-auto pr-1">
            {timelineAlerts.map((event) => {
              const Icon =
                event.tone === 'critical'
                  ? ShieldAlert
                  : event.tone === 'warning'
                    ? AlertTriangle
                    : ShieldCheck;
              const colorClass =
                event.tone === 'critical'
                  ? 'text-red-400 bg-red-500/10 border-red-500/25'
                  : event.tone === 'warning'
                    ? 'text-amber-400 bg-amber-500/10 border-amber-500/25'
                    : event.tone === 'success'
                      ? 'text-emerald-400 bg-emerald-500/10 border-emerald-500/25'
                      : 'text-[#A855F7] bg-[#8B5CF6]/15 border-[#8B5CF6]/30';

              return (
                <div
                  key={event.id}
                  className="cs-panel p-3.5 flex items-start justify-between gap-3"
                >
                  <div className="flex items-start gap-3 min-w-0">
                    <span
                      className={`flex items-center justify-center w-8 h-8 rounded-lg border shrink-0 ${colorClass}`}
                    >
                      <Icon className="w-4 h-4" aria-hidden="true" />
                    </span>
                    <div className="min-w-0 space-y-0.5">
                      <p className="text-xs font-semibold text-white truncate">{event.title}</p>
                      <p className="text-xs text-[#A1A1B5] font-mono truncate">{event.detail}</p>
                    </div>
                  </div>
                  <span className="text-[11px] font-mono tabular-nums text-[#71718A] shrink-0">
                    {event.time}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
