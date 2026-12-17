import { useEffect, useState } from 'react';
import { Link2, Loader2, ShieldCheck } from 'lucide-react';
import type { AnalysisMode, QuotaStats, UrlAnalysisResult } from '../types/security';
import { getSeverityMeta, SeverityText, SourceMetadataLine } from './SeverityBadge';

interface UrlAnalyzerPanelProps {
  mode: AnalysisMode;
  prefillUrl?: string;
  onResult: (result: UrlAnalysisResult, quota: QuotaStats) => void;
}

const SAMPLE_URLS = [
  { label: 'Official GitHub Docs', url: 'https://docs.github.com/en/code-security' },
  { label: 'Subdomain Brand Spoof', url: 'https://microsoft-login.verify-account.xyz/auth/signin?next=https://evil-collector.top' },
  { label: 'Userinfo "@" Redirect', url: 'https://accounts.google.com@198.51.100.44:8443/login.html' },
  { label: 'Punycode Homograph', url: 'http://xn--pypal-4ve.com/update-billing/invoice.iso' },
];

export function UrlAnalyzerPanel({ mode, prefillUrl, onResult }: UrlAnalyzerPanelProps) {
  const [urlInput, setUrlInput] = useState(prefillUrl || '');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlAnalysisResult | null>(null);

  useEffect(() => {
    if (prefillUrl) {
      setUrlInput(prefillUrl);
    }
  }, [prefillUrl]);

  async function runAnalysis(targetUrl: string) {
    const trimmed = targetUrl.trim();
    if (!trimmed) {
      setError('Enter a URL or domain to inspect.');
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/analyze/url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: trimmed, mode }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to analyze URL');
      }
      setResult(data.result);
      onResult(data.result, data.quota);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete URL inspection.');
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    void runAnalysis(urlInput);
  }

  const severityMeta = result ? getSeverityMeta(result.severity) : null;

  return (
    <div className="space-y-6 animate-panel-enter">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          URL Structural & AI Analyzer
        </h1>
        <p className="text-sm text-[#A1A1B5]">
          Zero-fetch lexical inspection in memory without connecting to untrusted hosts, paired with AI or rule-based security explanations.
        </p>
      </div>

      {/* Input Card */}
      <form onSubmit={handleSubmit} className="cs-card p-5 space-y-4">
        <div className="space-y-2">
          <label htmlFor="url-input" className="block text-xs font-medium text-[#A1A1B5]">
            Target URL or Domain
          </label>
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Link2 className="w-4 h-4 text-[#A855F7] absolute left-3.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                id="url-input"
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example.com/login or paste suspicious link"
                className="cs-input w-full min-h-[44px] pl-10 pr-4 py-2.5 text-sm font-mono"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="cs-btn-primary inline-flex items-center justify-center gap-2 min-h-[44px] px-5 py-2.5 text-sm font-medium disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  <span>Analyzing...</span>
                </>
              ) : (
                <span>Inspect URL</span>
              )}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 pt-1 text-xs">
          <span className="text-[#71718A]">Test samples:</span>
          {SAMPLE_URLS.map((sample) => (
            <button
              key={sample.label}
              type="button"
              onClick={() => {
                setUrlInput(sample.url);
                void runAnalysis(sample.url);
              }}
              className="py-1 text-[#A855F7] hover:text-white hover:underline font-medium cursor-pointer"
            >
              {sample.label}
            </button>
          ))}
        </div>

        {error && (
          <p role="alert" className="text-sm text-red-400">
            {error}
          </p>
        )}
      </form>

      {/* Loading Skeleton */}
      {loading && (
        <div className="cs-card p-6 space-y-4 animate-pulse">
          <div className="h-5 w-48 bg-[#8B5CF6]/20 rounded" />
          <div className="h-4 w-full bg-[#151522] rounded" />
          <div className="h-4 w-3/4 bg-[#151522] rounded" />
        </div>
      )}

      {/* Results View */}
      {!loading && result && severityMeta && (
        <div className="cs-card divide-y divide-[#8B5CF6]/15 animate-panel-enter">
          <div className="p-5 sm:p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2.5 text-xs text-[#A1A1B5]">
                  <SeverityText severity={result.severity} />
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    {new Date(result.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                <h2 className="text-xl font-semibold text-white">
                  {result.verdict}
                </h2>
              </div>

              <div className="sm:text-right shrink-0">
                <div className="text-xs text-[#A1A1B5]">Risk Score</div>
                <div className="text-3xl font-semibold font-mono tabular-nums text-white">
                  {result.riskScore}
                  <span className="text-sm font-normal text-[#A1A1B5]">/100</span>
                </div>
              </div>
            </div>

            <div className="w-full h-2 bg-[#080810] rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-300 ${severityMeta.barClass}`}
                style={{ width: `${Math.max(4, result.riskScore)}%` }}
              />
            </div>

            <SourceMetadataLine
              source={result.analysisSource}
              fallbackReason={result.fallbackReason}
              redactedForAi={result.redactedForAi}
            />
          </div>

          {/* Explanation */}
          <div className="p-5 sm:p-6 grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-white">Security Explanation</h3>
                <p className="mt-1.5 text-sm text-[#A1A1B5] leading-relaxed">
                  {result.aiExplanation.summary}
                </p>
              </div>
              <div>
                <h4 className="text-xs font-semibold text-[#71718A]">Potential Threat Scenario</h4>
                <p className="mt-1 text-sm text-[#A1A1B5] leading-relaxed">
                  {result.aiExplanation.threatScenario}
                </p>
              </div>
            </div>

            <div className="space-y-3">
              <h4 className="text-xs font-semibold text-[#71718A]">Verification Steps</h4>
              <ul className="space-y-2 text-sm text-[#A1A1B5]">
                {result.aiExplanation.verificationSteps.map((step, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <ShieldCheck className="w-4 h-4 text-[#A855F7] mt-0.5 shrink-0" aria-hidden="true" />
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* URL Anatomy */}
          <div className="p-5 sm:p-6 space-y-3">
            <h3 className="text-sm font-semibold text-white">URL Structural Anatomy</h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-sm">
              <div className="cs-panel p-3">
                <div className="text-xs text-[#A1A1B5]">Registrable Domain</div>
                <div className="mt-1 font-mono text-xs font-semibold text-white break-all">
                  {result.anatomy.registrableDomain}
                </div>
              </div>
              <div className="cs-panel p-3">
                <div className="text-xs text-[#A1A1B5]">Protocol & Port</div>
                <div className="mt-1 font-mono text-xs text-white">
                  {result.anatomy.protocol} · {result.anatomy.port}
                </div>
              </div>
              <div className="cs-panel p-3">
                <div className="text-xs text-[#A1A1B5]">Subdomains & Params</div>
                <div className="mt-1 font-mono tabular-nums text-xs text-white">
                  {result.anatomy.subdomainCount} sub · {result.anatomy.queryParamCount} query
                </div>
              </div>
              <div className="cs-panel p-3">
                <div className="text-xs text-[#A1A1B5]">Flags</div>
                <div className="mt-1 font-mono tabular-nums text-xs text-white">
                  {result.anatomy.urlLength} chars
                  {result.anatomy.isIpLiteral ? ' · IP' : ''}
                  {result.anatomy.isPunycode ? ' · Punycode' : ''}
                  {result.anatomy.hasCredentials ? ' · Userinfo@' : ''}
                </div>
              </div>
            </div>
          </div>

          {/* Deterministic Findings */}
          <div className="p-5 sm:p-6 space-y-3">
            <h3 className="text-sm font-semibold text-white">
              Detected Indicators ({result.findings.length})
            </h3>
            <div className="divide-y divide-[#8B5CF6]/10">
              {result.findings.map((finding) => (
                <div
                  key={finding.id}
                  className="py-3 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-start sm:justify-between gap-2"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[#A1A1B5]">
                      <SeverityText severity={finding.severity} />
                      <span aria-hidden="true">·</span>
                      <span>{finding.category}</span>
                    </div>
                    <p className="text-sm font-medium text-white">{finding.title}</p>
                    <p className="text-xs text-[#A1A1B5] leading-relaxed">{finding.detail}</p>
                  </div>
                  {finding.evidence && (
                    <code className="text-xs font-mono text-[#A855F7] bg-[#080810] border border-[#8B5CF6]/20 px-2.5 py-1 rounded-lg max-w-xs truncate shrink-0">
                      {finding.evidence}
                    </code>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
