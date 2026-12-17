import { useState } from 'react';
import { CheckCircle2, Loader2, Send, Trash2 } from 'lucide-react';
import type { AnalysisMode, AssistantMessage, QuotaStats } from '../types/security';
import { SourceMetadataLine } from './SeverityBadge';

interface AssistantPanelProps {
  mode: AnalysisMode;
  onQuotaUpdate: (quota: QuotaStats) => void;
}

const STARTER_QUESTIONS = [
  'Someone clicked a phishing link on a work laptop. What should we do in the first 15 minutes?',
  'How do I securely store GEMINI_API_KEY and IAM permissions when deploying to AWS?',
  'How can a Node.js backend prevent SSRF when inspecting user-submitted URLs?',
  'How does AI CyberShield conserve Gemini free-tier quota automatically?',
];

export function AssistantPanel({ mode, onQuotaUpdate }: AssistantPanelProps) {
  const [messages, setMessages] = useState<AssistantMessage[]>([
    {
      id: 'welcome-msg',
      role: 'assistant',
      timestamp: new Date().toISOString(),
      source: 'rule-only',
      content:
        'Ask any defensive cybersecurity question—phishing incident response, URL verification, AWS IAM & Secrets Manager hardening, or web app defense. Sensitive keys or card patterns are redacted automatically before AI inference.',
      checklist: [
        'Uses Gemini on the server with automatic rule-based playbook fallback.',
        'Operates strictly in defensive mode and never requests or exposes API keys.',
      ],
    },
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function sendMessage(text: string) {
    const trimmed = text.trim();
    if (!trimmed || loading) return;

    const userMsg: AssistantMessage = {
      id: `user-${Date.now()}`,
      role: 'user',
      content: trimmed,
      timestamp: new Date().toISOString(),
    };

    const nextMessages = [...messages, userMsg];
    setMessages(nextMessages);
    setInput('');
    setLoading(true);
    setError(null);

    try {
      const historyPayload = nextMessages
        .filter((m) => m.id !== 'welcome-msg')
        .slice(-6)
        .map((m) => ({ role: m.role, content: m.content }));

      const res = await fetch('/api/assistant/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: trimmed,
          history: historyPayload.slice(0, -1),
          mode,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Unable to get assistant response');
      }

      setMessages((prev) => [...prev, data.message]);
      onQuotaUpdate(data.quota);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed. Please try again.');
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    void sendMessage(input);
  }

  function handleClear() {
    setMessages((prev) => [prev[0]]);
    setError(null);
  }

  return (
    <div className="space-y-6 animate-panel-enter">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            AI Security Assistant
          </h1>
          <p className="text-sm text-[#A1A1B5]">
            Guided incident triage, secure architecture Q&A, and deterministic defensive playbooks.
          </p>
        </div>

        {messages.length > 1 && (
          <button
            type="button"
            onClick={handleClear}
            className="cs-btn-secondary inline-flex items-center gap-1.5 min-h-[40px] px-3.5 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Reset Thread</span>
          </button>
        )}
      </div>

      {/* Starter Topics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
        {STARTER_QUESTIONS.map((q) => (
          <button
            key={q}
            type="button"
            onClick={() => void sendMessage(q)}
            disabled={loading}
            className="cs-card cs-card-hover text-left text-xs px-4 py-3 min-h-[44px] text-[#A1A1B5] hover:text-white cursor-pointer"
          >
            {q}
          </button>
        ))}
      </div>

      {/* Conversation Box */}
      <div className="cs-card flex flex-col overflow-hidden">
        <div className="p-4 sm:p-5 space-y-5 max-h-[500px] overflow-y-auto">
          {messages.map((msg) => (
            <div
              key={msg.id}
              className={`flex flex-col space-y-2 ${
                msg.role === 'user' ? 'items-end' : 'items-start'
              }`}
            >
              <div className="flex items-center gap-2 text-xs text-[#71718A]">
                <span className="font-medium text-[#A1A1B5]">
                  {msg.role === 'user' ? 'You' : 'CyberShield Analyst'}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  {new Date(msg.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                </span>
              </div>

              <div
                className={`max-w-3xl rounded-2xl px-4 py-3 text-sm leading-relaxed space-y-3 ${
                  msg.role === 'user'
                    ? 'cs-btn-primary text-white'
                    : 'cs-panel text-[#E4E4F0]'
                }`}
              >
                <p className="whitespace-pre-wrap">{msg.content}</p>

                {msg.checklist && msg.checklist.length > 0 && (
                  <ul className="space-y-1.5 pt-2.5 border-t border-[#8B5CF6]/15 text-xs text-[#A1A1B5]">
                    {msg.checklist.map((item, i) => (
                      <li key={i} className="flex items-start gap-2">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 mt-0.5 shrink-0" aria-hidden="true" />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                )}

                {msg.role === 'assistant' && msg.source && msg.id !== 'welcome-msg' && (
                  <div className="pt-2 border-t border-[#8B5CF6]/15">
                    <SourceMetadataLine source={msg.source} fallbackReason={msg.fallbackReason} />
                  </div>
                )}
              </div>
            </div>
          ))}

          {loading && (
            <div className="flex items-center gap-2 text-xs text-[#A855F7]">
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              <span>Evaluating defensive guidance...</span>
            </div>
          )}
        </div>

        <form onSubmit={handleSubmit} className="p-4 border-t border-[#8B5CF6]/15 space-y-2 bg-[#0B0B14]/80">
          {error && (
            <p role="alert" className="text-xs text-red-400">
              {error}
            </p>
          )}
          <div className="flex gap-2.5">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about phishing triage, AWS security, secret hygiene, or URL risks..."
              aria-label="Ask security assistant"
              className="cs-input flex-1 min-h-[44px] px-4 py-2.5 text-sm"
            />
            <button
              type="submit"
              disabled={loading || !input.trim()}
              className="cs-btn-primary inline-flex items-center justify-center gap-2 min-h-[44px] px-4 py-2.5 text-sm font-medium disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Send className="w-4 h-4" aria-hidden="true" />
              <span className="hidden sm:inline">Send</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
