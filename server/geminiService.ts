import { GoogleGenAI } from '@google/genai';
import type {
  AiExplanation,
  AnalysisMode,
  AnalysisSource,
  AssistantMessage,
  PhishingAnalysisResult,
  QuotaStats,
  UrlAnalysisResult,
} from '../src/types/security.ts';
import { AnalysisCache, QuotaTracker, redactSensitiveData } from './cache.ts';
import {
  answerAssistantDeterministic,
  buildPhishingFallbackExplanation,
  buildUrlFallbackExplanation,
} from './securityEngine.ts';

const GEMINI_MODEL = 'gemini-4-hydrogen';

const EXPLANATION_SCHEMA = {
  type: 'object',
  properties: {
    summary: {
      type: 'string',
      description: 'Concise 2-sentence plain-English explanation of the security verdict.',
    },
    threatScenario: {
      type: 'string',
      description: 'Brief explanation of how an attacker or misconfiguration could exploit this pattern.',
    },
    verificationSteps: {
      type: 'array',
      items: { type: 'string' },
      description: '2 to 3 concrete defensive verification steps for the user.',
    },
    defenderTakeaway: {
      type: 'string',
      description: 'Single most important defensive takeaway sentence.',
    },
  },
  required: ['summary', 'threatScenario', 'verificationSteps', 'defenderTakeaway'],
};

const ASSISTANT_SCHEMA = {
  type: 'object',
  properties: {
    reply: {
      type: 'string',
      description: 'Clear, concise defensive cybersecurity answer in 2 to 4 sentences.',
    },
    checklist: {
      type: 'array',
      items: { type: 'string' },
      description: '3 to 4 actionable defensive steps.',
    },
  },
  required: ['reply', 'checklist'],
};

export const analysisCache = new AnalysisCache(250, 30 * 60 * 1000);
export const quotaTracker = new QuotaTracker(10);

function getConfiguredApiKey(): string | null {
  const raw = process.env.GEMINI_API_KEY?.trim();
  if (!raw || raw === 'MY_GEMINI_API_KEY' || raw.length < 10) {
    return null;
  }
  return raw;
}

function createClient(): GoogleGenAI | null {
  const apiKey = getConfiguredApiKey();
  if (!apiKey) return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

function withTimeout<T>(promise: Promise<T>, ms = 12000): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Gemini request timed out after ${ms}ms`));
    }, ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

function classifyGeminiError(err: unknown): { isQuotaError: boolean; message: string } {
  const rawMsg = err instanceof Error ? err.message : String(err);
  const lower = rawMsg.toLowerCase();

  if (lower.includes('429') || lower.includes('resource_exhausted') || lower.includes('quota') || lower.includes('rate limit')) {
    return {
      isQuotaError: true,
      message: 'Free-tier API quota exhausted (429) — automatically switched to deterministic rule-based fallback.',
    };
  }
  if (lower.includes('timed out')) {
    return {
      isQuotaError: false,
      message: 'AI explanation request timed out — served deterministic rule-based fallback.',
    };
  }
  if (lower.includes('403') || lower.includes('permission_denied') || lower.includes('api_key_invalid') || lower.includes('api key')) {
    return {
      isQuotaError: false,
      message: 'Gemini API key unavailable or invalid — served deterministic rule-based fallback. Check Settings > Secrets.',
    };
  }
  return {
    isQuotaError: false,
    message: 'AI explanation service temporarily unavailable — served deterministic rule-based fallback.',
  };
}

export function getQuotaStats(): QuotaStats {
  return quotaTracker.getStats(Boolean(getConfiguredApiKey()), GEMINI_MODEL, analysisCache.size);
}

export async function enrichUrlWithAi(
  base: Omit<UrlAnalysisResult, 'aiExplanation' | 'analysisSource' | 'fallbackReason' | 'redactedForAi'>,
  mode: AnalysisMode
): Promise<{
  aiExplanation: AiExplanation;
  analysisSource: AnalysisSource;
  fallbackReason?: string;
  redactedForAi: boolean;
}> {
  if (mode === 'rule-only') {
    quotaTracker.ruleOnlyCalls += 1;
    return {
      aiExplanation: buildUrlFallbackExplanation(base),
      analysisSource: 'rule-only',
      fallbackReason: 'Rule-only mode selected to conserve free-tier AI quota.',
      redactedForAi: false,
    };
  }

  const { sanitized: sanitizedUrl, redacted } = redactSensitiveData(base.normalizedUrl);
  const cacheKey = AnalysisCache.makeKey('url-ai', `${sanitizedUrl}|${base.riskScore}|${base.findings.map((f) => f.id).join(',')}`);
  const cached = analysisCache.get<AiExplanation>(cacheKey);
  if (cached) {
    quotaTracker.cacheHits += 1;
    return {
      aiExplanation: cached,
      analysisSource: 'cache',
      redactedForAi: redacted,
    };
  }

  const ai = createClient();
  if (!ai) {
    quotaTracker.ruleFallbackCalls += 1;
    return {
      aiExplanation: buildUrlFallbackExplanation(base),
      analysisSource: 'rule-based-fallback',
      fallbackReason: 'GEMINI_API_KEY not configured on server — served deterministic rule-based analysis.',
      redactedForAi: redacted,
    };
  }

  const quotaGate = quotaTracker.canCallGemini();
  if (!quotaGate.allowed) {
    quotaTracker.ruleFallbackCalls += 1;
    return {
      aiExplanation: buildUrlFallbackExplanation(base),
      analysisSource: 'rule-based-fallback',
      fallbackReason: quotaGate.reason,
      redactedForAi: redacted,
    };
  }

  try {
    quotaTracker.recordGeminiCall();
    const compactContext = {
      domain: base.anatomy.registrableDomain,
      protocol: base.anatomy.protocol,
      riskScore: base.riskScore,
      severity: base.severity,
      findings: base.findings.slice(0, 5).map((f) => `${f.title}: ${f.detail}`),
      urlSnippet: sanitizedUrl.slice(0, 180),
    };

    const interaction = await withTimeout(
      ai.interactions.create({
        model: GEMINI_MODEL,
        system_instruction:
          'You are AI CyberShield, a strictly defensive cybersecurity analyst. Explain URL risks clearly and concisely for non-specialists without offensive instructions.',
        input: `Explain this deterministic URL inspection result in plain language:\n${JSON.stringify(compactContext)}`,
        store: false,
        generation_config: { thinking_level: 'low' },
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: EXPLANATION_SCHEMA,
        },
      }),
      12000
    );

    const rawText = interaction.output_text?.trim();
    if (!rawText) {
      throw new Error('Empty AI explanation response');
    }

    const parsed = JSON.parse(rawText) as AiExplanation;
    if (!parsed.summary || !Array.isArray(parsed.verificationSteps)) {
      throw new Error('Invalid AI explanation schema');
    }

    analysisCache.set(cacheKey, parsed);
    return {
      aiExplanation: parsed,
      analysisSource: 'gemini',
      redactedForAi: redacted,
    };
  } catch (err) {
    const { isQuotaError, message } = classifyGeminiError(err);
    if (isQuotaError) {
      quotaTracker.triggerCooldown(60);
    }
    quotaTracker.ruleFallbackCalls += 1;
    return {
      aiExplanation: buildUrlFallbackExplanation(base),
      analysisSource: 'rule-based-fallback',
      fallbackReason: message,
      redactedForAi: redacted,
    };
  }
}

export async function enrichPhishingWithAi(
  base: Omit<PhishingAnalysisResult, 'aiExplanation' | 'analysisSource' | 'fallbackReason' | 'redactedForAi'>,
  rawBodySnippet: string,
  mode: AnalysisMode
): Promise<{
  aiExplanation: AiExplanation;
  analysisSource: AnalysisSource;
  fallbackReason?: string;
  redactedForAi: boolean;
}> {
  if (mode === 'rule-only') {
    quotaTracker.ruleOnlyCalls += 1;
    return {
      aiExplanation: buildPhishingFallbackExplanation(base),
      analysisSource: 'rule-only',
      fallbackReason: 'Rule-only mode selected to conserve free-tier AI quota.',
      redactedForAi: false,
    };
  }

  const { sanitized: sanitizedBody, redacted } = redactSensitiveData(rawBodySnippet.slice(0, 700));
  const cacheKey = AnalysisCache.makeKey(
    'phishing-ai',
    `${base.senderSummary}|${base.subjectSummary}|${sanitizedBody}|${base.riskScore}`
  );
  const cached = analysisCache.get<AiExplanation>(cacheKey);
  if (cached) {
    quotaTracker.cacheHits += 1;
    return {
      aiExplanation: cached,
      analysisSource: 'cache',
      redactedForAi: redacted,
    };
  }

  const ai = createClient();
  if (!ai) {
    quotaTracker.ruleFallbackCalls += 1;
    return {
      aiExplanation: buildPhishingFallbackExplanation(base),
      analysisSource: 'rule-based-fallback',
      fallbackReason: 'GEMINI_API_KEY not configured on server — served deterministic rule-based analysis.',
      redactedForAi: redacted,
    };
  }

  const quotaGate = quotaTracker.canCallGemini();
  if (!quotaGate.allowed) {
    quotaTracker.ruleFallbackCalls += 1;
    return {
      aiExplanation: buildPhishingFallbackExplanation(base),
      analysisSource: 'rule-based-fallback',
      fallbackReason: quotaGate.reason,
      redactedForAi: redacted,
    };
  }

  try {
    quotaTracker.recordGeminiCall();
    const compactContext = {
      sender: base.senderSummary,
      subject: base.subjectSummary,
      riskScore: base.riskScore,
      severity: base.severity,
      findings: base.findings.slice(0, 6).map((f) => `${f.title}: ${f.detail}`),
      extractedUrls: base.extractedUrls.slice(0, 4).map((u) => `${u.hostname} (${u.riskScore}/100)`),
      excerpt: sanitizedBody,
    };

    const interaction = await withTimeout(
      ai.interactions.create({
        model: GEMINI_MODEL,
        system_instruction:
          'You are AI CyberShield, a strictly defensive SOC analyst. Explain why this message scored as it did and give safe verification guidance. Keep explanations concise.',
        input: `Analyze this phishing triage summary:\n${JSON.stringify(compactContext)}`,
        store: false,
        generation_config: { thinking_level: 'low' },
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: EXPLANATION_SCHEMA,
        },
      }),
      12000
    );

    const rawText = interaction.output_text?.trim();
    if (!rawText) {
      throw new Error('Empty AI phishing response');
    }

    const parsed = JSON.parse(rawText) as AiExplanation;
    if (!parsed.summary || !Array.isArray(parsed.verificationSteps)) {
      throw new Error('Invalid AI phishing schema');
    }

    analysisCache.set(cacheKey, parsed);
    return {
      aiExplanation: parsed,
      analysisSource: 'gemini',
      redactedForAi: redacted,
    };
  } catch (err) {
    const { isQuotaError, message } = classifyGeminiError(err);
    if (isQuotaError) {
      quotaTracker.triggerCooldown(60);
    }
    quotaTracker.ruleFallbackCalls += 1;
    return {
      aiExplanation: buildPhishingFallbackExplanation(base),
      analysisSource: 'rule-based-fallback',
      fallbackReason: message,
      redactedForAi: redacted,
    };
  }
}

export async function runDefensiveAssistant(
  message: string,
  history: Array<{ role: 'user' | 'assistant'; content: string }>,
  mode: AnalysisMode
): Promise<Omit<AssistantMessage, 'id' | 'timestamp'> & { redactedForAi: boolean }> {
  const { sanitized: cleanMessage, redacted } = redactSensitiveData(message.trim());

  // Always block offensive/exploit queries locally before spending AI quota!
  if (/\b(hack into|exploit|bypass|crack password|ransomware payload|sqlmap|ddos|brute force|keylogger|steal token)\b/i.test(cleanMessage)) {
    const safeRefusal = answerAssistantDeterministic(cleanMessage);
    quotaTracker.ruleOnlyCalls += 1;
    return {
      role: 'assistant',
      content: safeRefusal.reply,
      checklist: safeRefusal.checklist,
      source: 'rule-only',
      fallbackReason: 'Defensive policy guardrail handled request locally without spending AI quota.',
      redactedForAi: redacted,
    };
  }

  if (mode === 'rule-only') {
    const fallback = answerAssistantDeterministic(cleanMessage);
    quotaTracker.ruleOnlyCalls += 1;
    return {
      role: 'assistant',
      content: fallback.reply,
      checklist: fallback.checklist,
      source: 'rule-only',
      fallbackReason: 'Rule-only mode selected to conserve free-tier AI quota.',
      redactedForAi: redacted,
    };
  }

  // Cache single-turn common defensive questions to save free-tier quota
  const recentTurnContext = history.slice(-2).map((h) => `${h.role}:${h.content.slice(0, 120)}`).join('|');
  const cacheKey = AnalysisCache.makeKey('assistant', `${recentTurnContext}::${cleanMessage.toLowerCase()}`);
  const cached = analysisCache.get<{ reply: string; checklist: string[] }>(cacheKey);
  if (cached) {
    quotaTracker.cacheHits += 1;
    return {
      role: 'assistant',
      content: cached.reply,
      checklist: cached.checklist,
      source: 'cache',
      redactedForAi: redacted,
    };
  }

  const ai = createClient();
  if (!ai) {
    const fallback = answerAssistantDeterministic(cleanMessage);
    quotaTracker.ruleFallbackCalls += 1;
    return {
      role: 'assistant',
      content: fallback.reply,
      checklist: fallback.checklist,
      source: 'rule-based-fallback',
      fallbackReason: 'GEMINI_API_KEY not configured on server — served deterministic defensive playbook.',
      redactedForAi: redacted,
    };
  }

  const quotaGate = quotaTracker.canCallGemini();
  if (!quotaGate.allowed) {
    const fallback = answerAssistantDeterministic(cleanMessage);
    quotaTracker.ruleFallbackCalls += 1;
    return {
      role: 'assistant',
      content: fallback.reply,
      checklist: fallback.checklist,
      source: 'rule-based-fallback',
      fallbackReason: quotaGate.reason,
      redactedForAi: redacted,
    };
  }

  try {
    quotaTracker.recordGeminiCall();
    const condensedHistory = history
      .slice(-4)
      .map((turn) => `${turn.role === 'user' ? 'User' : 'Analyst'}: ${redactSensitiveData(turn.content).sanitized.slice(0, 260)}`)
      .join('\n');

    const promptInput = condensedHistory
      ? `Recent context:\n${condensedHistory}\n\nCurrent defensive question:\n${cleanMessage}`
      : cleanMessage;

    const interaction = await withTimeout(
      ai.interactions.create({
        model: GEMINI_MODEL,
        system_instruction:
          'You are AI CyberShield Assistant, a strictly defensive cybersecurity advisor. Provide practical hardening, phishing triage, AWS security, and incident response guidance. Never provide offensive exploits or ask users for API keys.',
        input: promptInput,
        store: false,
        generation_config: { thinking_level: 'low' },
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: ASSISTANT_SCHEMA,
        },
      }),
      12000
    );

    const rawText = interaction.output_text?.trim();
    if (!rawText) {
      throw new Error('Empty AI assistant response');
    }

    const parsed = JSON.parse(rawText) as { reply: string; checklist: string[] };
    if (!parsed.reply || !Array.isArray(parsed.checklist)) {
      throw new Error('Invalid AI assistant schema');
    }

    analysisCache.set(cacheKey, parsed);
    return {
      role: 'assistant',
      content: parsed.reply,
      checklist: parsed.checklist,
      source: 'gemini',
      redactedForAi: redacted,
    };
  } catch (err) {
    const { isQuotaError, message: reason } = classifyGeminiError(err);
    if (isQuotaError) {
      quotaTracker.triggerCooldown(60);
    }
    const fallback = answerAssistantDeterministic(cleanMessage);
    quotaTracker.ruleFallbackCalls += 1;
    return {
      role: 'assistant',
      content: fallback.reply,
      checklist: fallback.checklist,
      source: 'rule-based-fallback',
      fallbackReason: reason,
      redactedForAi: redacted,
    };
  }
}
