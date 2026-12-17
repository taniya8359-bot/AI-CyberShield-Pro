import { useState } from 'react';
import { Database, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import type { AnalysisMode, QuotaStats } from '../types/security';
import { DocsDeploymentPanel } from './DocsDeploymentPanel';

interface SettingsPanelProps {
  mode: AnalysisMode;
  quota: QuotaStats | null;
  onChangeMode: (mode: AnalysisMode) => void;
  onQuotaRefresh: (quota: QuotaStats) => void;
  onClearHistory: () => void;
}

export function SettingsPanel({
  mode,
  quota,
  onChangeMode,
  onQuotaRefresh,
  onClearHistory,
}: SettingsPanelProps) {
  const [clearingCache, setClearingCache] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  async function handleClearServerCache() {
    setClearingCache(true);
    setStatusMessage(null);
    try {
      const res = await fetch('/api/cache/clear', { method: 'POST' });
      const data = await res.json();
      if (res.ok && data.quota) {
        onQuotaRefresh(data.quota);
        setStatusMessage('Server-side analysis cache cleared.');
      }
    } catch {
      setStatusMessage('Unable to clear server cache.');
    } finally {
      setClearingCache(false);
    }
  }

  return (
    <div className="space-y-6 animate-panel-enter">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Settings & Infrastructure Blueprints
        </h1>
        <p className="text-sm text-[#A1A1B5]">
          Manage analysis engine preferences, server cache, local audit storage, and GitHub / AWS documentation.
        </p>
      </div>

      {/* Controls Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="cs-card p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">Analysis Engine Mode</h2>
              <p className="text-xs text-[#A1A1B5] mt-1">
                Switch between Gemini AI + deterministic rules or 100% local rule-only mode to preserve free-tier quota.
              </p>
            </div>
            <ShieldCheck className="w-5 h-5 text-[#A855F7] shrink-0" aria-hidden="true" />
          </div>

          <div className="grid grid-cols-2 gap-2 p-1.5 bg-[#080810] border border-[#8B5CF6]/20 rounded-xl">
            <button
              type="button"
              onClick={() => onChangeMode('auto')}
              className={`min-h-[42px] px-3 py-2 text-xs font-medium rounded-lg transition-colors cursor-pointer ${
                mode === 'auto'
                  ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                  : 'text-[#A1A1B5] hover:text-white'
              }`}
            >
              AI + Deterministic Rules
            </button>
            <button
              type="button"
              onClick={() => onChangeMode('rule-only')}
              className={`min-h-[42px] px-3 py-2 text-xs font-medium rounded-lg transition-colors cursor-pointer ${
                mode === 'rule-only'
                  ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                  : 'text-[#A1A1B5] hover:text-white'
              }`}
            >
              Rule-Only (0 Quota)
            </button>
          </div>

          <div className="cs-panel p-3.5 text-xs text-[#A1A1B5] space-y-1">
            <div className="flex justify-between">
              <span>Server AI Status</span>
              <span className="font-mono text-white">
                {quota?.aiConfigured ? 'Configured (gemini-4-hydrogen)' : 'Rule Fallback Active'}
              </span>
            </div>
            <div className="flex justify-between">
              <span>Rate Limit Guard</span>
              <span className="font-mono tabular-nums text-white">
                {quota ? `${quota.rpmUsed}/${quota.rpmLimit} per min` : '10/min'}
              </span>
            </div>
          </div>
        </div>

        <div className="cs-card p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">Cache & Session Storage</h2>
              <p className="text-xs text-[#A1A1B5] mt-1">
                Clear the server-side 30-minute LRU response cache or wipe local browser scan history.
              </p>
            </div>
            <Database className="w-5 h-5 text-[#8B5CF6] shrink-0" aria-hidden="true" />
          </div>

          <div className="cs-panel p-3.5 text-xs text-[#A1A1B5] space-y-1">
            <div className="flex justify-between">
              <span>Cached Server Entries</span>
              <span className="font-mono tabular-nums text-white">{quota?.cacheEntries ?? 0}</span>
            </div>
            <div className="flex justify-between">
              <span>Total Cache Hits Saved</span>
              <span className="font-mono tabular-nums text-emerald-400">{quota?.cacheHits ?? 0}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleClearServerCache}
              disabled={clearingCache}
              className="cs-btn-secondary inline-flex items-center gap-2 min-h-[42px] px-4 py-2 text-xs font-medium cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${clearingCache ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>Clear Server Cache</span>
            </button>
            <button
              type="button"
              onClick={() => {
                onClearHistory();
                setStatusMessage('Local session scan history cleared.');
              }}
              className="inline-flex items-center gap-2 min-h-[42px] px-4 py-2 text-xs font-medium text-red-400 bg-[#151522] border border-[#8B5CF6]/15 hover:border-red-500/40 rounded-xl transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Reset Local History</span>
            </button>
          </div>

          {statusMessage && <p className="text-xs text-emerald-400">{statusMessage}</p>}
        </div>
      </div>

      {/* Embedded Architecture, GitHub & AWS Deployment Documentation */}
      <div className="space-y-3 pt-2">
        <h2 className="text-lg font-semibold text-white">Documentation & Deployment Configs</h2>
        <DocsDeploymentPanel />
      </div>
    </div>
  );
}
