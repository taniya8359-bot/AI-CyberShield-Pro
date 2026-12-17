import { useMemo, useState } from 'react';
import { Download, FileSpreadsheet, Search, Trash2 } from 'lucide-react';
import type { ScanHistoryItem } from '../types/security';
import { SeverityText } from './SeverityBadge';

interface ReportsPanelProps {
  history: ScanHistoryItem[];
  onExportJson: () => void;
  onClearHistory: () => void;
  onNavigate: (tab: 'url' | 'phishing') => void;
}

export function ReportsPanel({
  history,
  onExportJson,
  onClearHistory,
  onNavigate,
}: ReportsPanelProps) {
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | 'url' | 'phishing'>('all');

  const rows = useMemo(() => {
    return history.filter((item) => {
      if (typeFilter !== 'all' && item.type !== typeFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          item.target.toLowerCase().includes(q) ||
          item.verdict.toLowerCase().includes(q) ||
          item.summary.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [history, typeFilter, search]);

  function handleExportCsv() {
    const header = ['Timestamp', 'Module', 'Target', 'Severity', 'RiskScore', 'Verdict', 'AnalysisSource'];
    const csvEscape = (v: string | number) => `"${String(v).replace(/"/g, '""')}"`;
    const lines = [
      header.join(','),
      ...rows.map((r) =>
        [r.timestamp, r.type, r.target, r.severity, r.riskScore, r.verdict, r.source].map(csvEscape).join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai-cybershield-audit-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6 animate-panel-enter">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-white">Security Reports</h1>
          <p className="text-sm text-[#A1A1B5]">
            Exportable session audit ledger of verified URL inspections and phishing/email triage findings.
          </p>
        </div>

        {history.length > 0 && (
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleExportCsv}
              className="cs-btn-secondary inline-flex items-center gap-2 min-h-[40px] px-3.5 py-2 text-xs font-medium cursor-pointer"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-[#A855F7]" aria-hidden="true" />
              <span>Download CSV</span>
            </button>
            <button
              type="button"
              onClick={onExportJson}
              className="cs-btn-primary inline-flex items-center gap-2 min-h-[40px] px-3.5 py-2 text-xs font-medium cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={onClearHistory}
              className="inline-flex items-center gap-1.5 min-h-[40px] px-3 py-2 text-xs font-medium text-red-400 bg-[#151522] border border-[#8B5CF6]/15 hover:border-red-500/40 rounded-xl transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Clear</span>
            </button>
          </div>
        )}
      </div>

      <div className="cs-card overflow-hidden">
        <div className="p-4 sm:p-5 border-b border-[#8B5CF6]/15 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-[#A1A1B5] absolute left-3.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search audit records..."
              aria-label="Search security reports"
              className="cs-input w-full min-h-[40px] pl-9 pr-3 py-1.5 text-sm"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-[#080810] border border-[#8B5CF6]/20 rounded-xl w-fit">
            {(['all', 'url', 'phishing'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setTypeFilter(tab)}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                  typeFilter === tab
                    ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                    : 'text-[#A1A1B5] hover:text-white'
                }`}
              >
                {tab === 'all' ? 'All Scans' : tab === 'url' ? 'URLs' : 'Email & Phishing'}
              </button>
            ))}
          </div>
        </div>

        {rows.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <p className="text-sm font-medium text-white">
              {history.length === 0 ? 'No audit reports generated yet' : 'No matching records'}
            </p>
            <p className="text-xs text-[#A1A1B5] max-w-md mx-auto">
              {history.length === 0
                ? 'Run URL or phishing inspections to build an exportable audit log.'
                : 'Adjust your search query or filter tab.'}
            </p>
            {history.length === 0 && (
              <div className="flex flex-wrap justify-center gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => onNavigate('url')}
                  className="cs-btn-primary px-4 py-2 text-xs font-medium cursor-pointer"
                >
                  Inspect a URL
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('phishing')}
                  className="cs-btn-secondary px-4 py-2 text-xs font-medium cursor-pointer"
                >
                  Analyze an Email
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#8B5CF6]/15 text-xs font-medium text-[#A1A1B5]">
                  <th className="py-3 px-5">Module</th>
                  <th className="py-3 px-4">Target & Verdict</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4 text-right">Score</th>
                  <th className="py-3 px-4">Source</th>
                  <th className="py-3 px-5 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#8B5CF6]/10 text-sm">
                {rows.map((item) => (
                  <tr key={item.id} className="hover:bg-[#151522]/75 transition-colors">
                    <td className="py-3.5 px-5 text-xs font-medium text-white whitespace-nowrap">
                      {item.type === 'url' ? 'URL Analyzer' : 'Phishing / Email'}
                    </td>
                    <td className="py-3.5 px-4 max-w-[300px]">
                      <div className="font-mono text-xs text-white truncate">{item.target}</div>
                      <div className="text-xs text-[#A1A1B5] truncate">{item.verdict}</div>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <SeverityText severity={item.severity} />
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono tabular-nums text-xs font-semibold text-[#A855F7]">
                      {item.riskScore}/100
                    </td>
                    <td className="py-3.5 px-4 text-xs text-[#A1A1B5] whitespace-nowrap">
                      {item.source === 'gemini'
                        ? 'Gemini AI'
                        : item.source === 'cache'
                          ? 'Cache'
                          : item.source === 'rule-only'
                            ? 'Rule-Only'
                            : 'Rule Fallback'}
                    </td>
                    <td className="py-3.5 px-5 text-right font-mono tabular-nums text-xs text-[#71718A] whitespace-nowrap">
                      {new Date(item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
