import { useEffect, useState } from 'react';
import { ArrowUpRight, ChevronDown, ChevronUp, Loader2, ShieldCheck } from 'lucide-react';
import type { AnalysisMode, PhishingAnalysisResult, QuotaStats } from '../types/security';
import { getSeverityMeta, SeverityText, SourceMetadataLine } from './SeverityBadge';

interface PhishingDetectorPanelProps {
  mode: AnalysisMode;
  defaultFocus?: 'phishing' | 'email';
  onResult: (result: PhishingAnalysisResult, quota: QuotaStats) => void;
  onInspectUrl: (url: string) => void;
}

const PHISHING_SAMPLES = [
  {
    label: 'Legitimate Receipt',
    sender: 'GitHub <noreply@github.com>',
    subject: 'Your GitHub Sponsors receipt for April',
    headers: 'Authentication-Results: spf=pass dkim=pass dmarc=pass',
    body: 'Thank you for supporting open-source maintainers on GitHub. You can view your billing receipt inside your account settings at https://github.com/settings/billing anytime.',
  },
  {
    label: 'Urgent Billing Spoof',
    sender: 'Microsoft Account Security <support@billing-alert-center.xyz>',
    subject: 'Urgent Action: Unusual sign-in detected — account suspended within 24 hours',
    headers: 'Authentication-Results: spf=fail dkim=fail dmarc=fail\nReply-To: recovery@mail-verify.top',
    body: 'Dear Customer, we detected an unauthorized login to your Microsoft 365 account. Verify your password and reset your MFA immediately to prevent permanent closure: https://microsoft-login.verify-account.xyz/auth/signin?next=https://evil-collector.top',
  },
  {
    label: 'BEC Wire / Payroll Lure',
    sender: 'CFO Executive Office <ceo.finance.desk@gmail.com>',
    subject: 'Confidential wire transfer / direct deposit update',
    headers: 'Reply-To: external-wire@proton.me',
    body: 'Hi, I am in a board meeting and cannot take calls. Please process an urgent wire transfer and reply with the confirmation receipt. Also open the attached payroll_update.html file immediately.',
  },
];

export function PhishingDetectorPanel({
  mode,
  defaultFocus = 'phishing',
  onResult,
  onInspectUrl,
}: PhishingDetectorPanelProps) {
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [headers, setHeaders] = useState('');
  const [showHeaders, setShowHeaders] = useState(defaultFocus === 'email');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<PhishingAnalysisResult | null>(null);

  useEffect(() => {
    if (defaultFocus === 'email') {
      setShowHeaders(true);
    }
  }, [defaultFocus]);

  async function runCheck(payload: { sender: string; subject: string; body: string; headers: string }) {
    if (!payload.body.trim()) {
      setError('Paste the email, SMS, or chat message body to analyze.');
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/analyze/phishing', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...payload, mode }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to analyze message');
      }
      setResult(data.result);
      onResult(data.result, data.quota);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete phishing detection.');
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    void runCheck({ sender, subject, body, headers });
  }

  const severityMeta = result ? getSeverityMeta(result.severity) : null;

  return (
    <div className="space-y-6 animate-panel-enter">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            {defaultFocus === 'email'
              ? 'Email & Header Security Analyzer'
              : 'Phishing & Social Engineering Detector'}
          </h1>
          <p className="text-sm text-[#A1A1B5]">
            Detects sender domain spoofing, SPF/DKIM/DMARC header failures, urgency framing, risky attachments, and embedded URLs.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-[#0B0B14] border border-[#8B5CF6]/20 rounded-xl w-fit shrink-0">
          <button
            type="button"
            onClick={() => setShowHeaders(false)}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
              !showHeaders
                ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                : 'text-[#A1A1B5] hover:text-white'
            }`}
          >
            Message Triage
          </button>
          <button
            type="button"
            onClick={() => setShowHeaders(true)}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
              showHeaders
                ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                : 'text-[#A1A1B5] hover:text-white'
            }`}
          >
            Email Headers
          </button>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="cs-card p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-1.5">
            <label htmlFor="phish-sender" className="block text-xs font-medium text-[#A1A1B5]">
              Sender Display Name & Email (optional)
            </label>
            <input
              id="phish-sender"
              type="text"
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              placeholder="Support Team <alerts@example.com>"
              className="cs-input w-full min-h-[44px] px-3.5 py-2 text-sm"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="phish-subject" className="block text-xs font-medium text-[#A1A1B5]">
              Subject Line (optional)
            </label>
            <input
              id="phish-subject"
              type="text"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              placeholder="Action required: verify account access"
              className="cs-input w-full min-h-[44px] px-3.5 py-2 text-sm"
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <label htmlFor="phish-body" className="block text-xs font-medium text-[#A1A1B5]">
            Email / Message Body
          </label>
          <textarea
            id="phish-body"
            rows={5}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            placeholder="Paste suspicious email content, SMS, or chat message here..."
            className="cs-input w-full px-3.5 py-2.5 text-sm"
          />
        </div>

        <div>
          <button
            type="button"
            onClick={() => setShowHeaders((prev) => !prev)}
            className="inline-flex items-center gap-1.5 py-1.5 text-xs font-medium text-[#A1A1B5] hover:text-[#A855F7] cursor-pointer"
          >
            {showHeaders ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            <span>{showHeaders ? 'Hide Raw Email Headers' : 'Include Raw Email Headers (SPF / DKIM / DMARC / Reply-To)'}</span>
          </button>

          {showHeaders && (
            <div className="mt-2">
              <textarea
                rows={3}
                value={headers}
                onChange={(e) => setHeaders(e.target.value)}
                placeholder="Authentication-Results: spf=pass dkim=pass dmarc=pass&#10;Reply-To: support@domain.com"
                aria-label="Raw email headers"
                className="cs-input w-full px-3.5 py-2 text-xs font-mono"
              />
            </div>
          )}
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pt-1">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
            <span className="text-[#71718A]">Test samples:</span>
            {PHISHING_SAMPLES.map((sample) => (
              <button
                key={sample.label}
                type="button"
                onClick={() => {
                  setSender(sample.sender);
                  setSubject(sample.subject);
                  setBody(sample.body);
                  setHeaders(sample.headers);
                  if (sample.headers) setShowHeaders(true);
                  void runCheck(sample);
                }}
                className="py-1 text-[#A855F7] hover:text-white hover:underline font-medium cursor-pointer"
              >
                {sample.label}
              </button>
            ))}
          </div>

          <button
            type="submit"
            disabled={loading}
            className="cs-btn-primary inline-flex items-center justify-center gap-2 min-h-[44px] px-5 py-2.5 text-sm font-medium disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                <span>Scanning...</span>
              </>
            ) : (
              <span>Analyze Message</span>
            )}
          </button>
        </div>

        {error && (
          <p role="alert" className="text-sm text-red-400">
            {error}
          </p>
        )}
      </form>

      {loading && (
        <div className="cs-card p-6 space-y-4 animate-pulse">
          <div className="h-5 w-52 bg-[#8B5CF6]/20 rounded" />
          <div className="h-4 w-full bg-[#151522] rounded" />
          <div className="h-4 w-2/3 bg-[#151522] rounded" />
        </div>
      )}

      {!loading && result && severityMeta && (
        <div className="cs-card divide-y divide-[#8B5CF6]/15 animate-panel-enter">
          <div className="p-5 sm:p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs text-[#A1A1B5]">
                  <SeverityText severity={result.severity} />
                  <span aria-hidden="true">·</span>
                  <span className="truncate max-w-xs">{result.senderSummary}</span>
                </div>
                <h2 className="text-xl font-semibold text-white">{result.verdict}</h2>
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

          <div className="p-5 sm:p-6 grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 space-y-4">
              <div>
                <h3 className="text-sm font-semibold text-white">Triage Explanation</h3>
                <p className="mt-1.5 text-sm text-[#A1A1B5] leading-relaxed">
                  {result.aiExplanation.summary}
                </p>
              </div>
              <div>
                <h4 className="text-xs font-semibold text-[#71718A]">Social Engineering Pattern</h4>
                <p className="mt-1 text-sm text-[#A1A1B5] leading-relaxed">
                  {result.aiExplanation.threatScenario}
                </p>
              </div>
            </div>

            <div className="space-y-3">
              <h4 className="text-xs font-semibold text-[#71718A]">Recommended Actions</h4>
              <ul className="space-y-2 text-sm text-[#A1A1B5]">
                {result.recommendedActions.map((step, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <ShieldCheck className="w-4 h-4 text-[#A855F7] mt-0.5 shrink-0" aria-hidden="true" />
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {result.extractedUrls.length > 0 && (
            <div className="p-5 sm:p-6 space-y-3">
              <h3 className="text-sm font-semibold text-white">
                Extracted Embedded Links ({result.extractedUrls.length})
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#8B5CF6]/15 text-xs font-medium text-[#A1A1B5]">
                      <th className="py-2.5 pr-4">Hostname</th>
                      <th className="py-2.5 px-3">Primary Signal</th>
                      <th className="py-2.5 px-3 text-right">Risk</th>
                      <th className="py-2.5 pl-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#8B5CF6]/10 text-sm">
                    {result.extractedUrls.map((u, idx) => (
                      <tr key={idx}>
                        <td className="py-2.5 pr-4 font-mono text-xs text-white max-w-[200px] truncate">
                          {u.hostname}
                        </td>
                        <td className="py-2.5 px-3 text-xs text-[#A1A1B5]">{u.topReason}</td>
                        <td className="py-2.5 px-3 text-right font-mono tabular-nums text-xs font-semibold">
                          <SeverityText severity={u.severity} />
                        </td>
                        <td className="py-2.5 pl-3 text-right">
                          <button
                            type="button"
                            onClick={() => onInspectUrl(u.url)}
                            className="inline-flex items-center gap-1 py-1 text-xs font-medium text-[#A855F7] hover:underline cursor-pointer"
                          >
                            <span>Inspect</span>
                            <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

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
