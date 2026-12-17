import crypto from 'node:crypto';
import type { QuotaStats } from '../src/types/security.ts';

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

export class AnalysisCache {
  private readonly store = new Map<string, CacheEntry<unknown>>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;

  constructor(maxEntries = 250, ttlMs = 30 * 60 * 1000) {
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
  }

  static makeKey(namespace: string, payload: string): string {
    const hash = crypto.createHash('sha256').update(payload).digest('hex').slice(0, 24);
    return `${namespace}:${hash}`;
  }

  get<T>(key: string): T | null {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return null;
    }
    // Refresh LRU order
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.value as T;
  }

  set<T>(key: string, value: T): void {
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey) this.store.delete(oldestKey);
    }
    this.store.set(key, {
      value,
      expiresAt: Date.now() + this.ttlMs,
    });
  }

  get size(): number {
    return this.store.size;
  }

  clear(): void {
    this.store.clear();
  }
}

export class QuotaTracker {
  public geminiCalls = 0;
  public cacheHits = 0;
  public ruleFallbackCalls = 0;
  public ruleOnlyCalls = 0;

  private rateLimitedUntil = 0;
  private readonly callTimestamps: number[] = [];
  private readonly rpmLimit: number;

  constructor(rpmLimit = 10) {
    this.rpmLimit = rpmLimit;
  }

  private pruneWindow(now: number): void {
    const cutoff = now - 60_000;
    while (this.callTimestamps.length > 0 && this.callTimestamps[0] < cutoff) {
      this.callTimestamps.shift();
    }
  }

  canCallGemini(): { allowed: boolean; reason?: string } {
    const now = Date.now();
    if (now < this.rateLimitedUntil) {
      const sec = Math.ceil((this.rateLimitedUntil - now) / 1000);
      return {
        allowed: false,
        reason: `Free-tier quota cooldown active (${sec}s remaining) — served rule-based analysis.`,
      };
    }
    this.pruneWindow(now);
    if (this.callTimestamps.length >= this.rpmLimit) {
      return {
        allowed: false,
        reason: `Local quota guard (${this.rpmLimit} AI calls/min limit) reached — served rule-based analysis.`,
      };
    }
    return { allowed: true };
  }

  recordGeminiCall(): void {
    const now = Date.now();
    this.pruneWindow(now);
    this.callTimestamps.push(now);
    this.geminiCalls += 1;
  }

  triggerCooldown(seconds = 60): void {
    this.rateLimitedUntil = Date.now() + seconds * 1000;
  }

  getStats(aiConfigured: boolean, modelName: string, cacheEntries: number): QuotaStats {
    const now = Date.now();
    this.pruneWindow(now);
    const remainingMs = Math.max(0, this.rateLimitedUntil - now);
    return {
      aiConfigured,
      modelName,
      geminiCalls: this.geminiCalls,
      cacheHits: this.cacheHits,
      ruleFallbackCalls: this.ruleFallbackCalls,
      ruleOnlyCalls: this.ruleOnlyCalls,
      cacheEntries,
      cooldownActive: remainingMs > 0,
      cooldownRemainingSec: Math.ceil(remainingMs / 1000),
      rpmUsed: this.callTimestamps.length,
      rpmLimit: this.rpmLimit,
    };
  }
}

/**
 * Redacts obvious secrets, tokens, and payment card sequences before sending
 * user-submitted email/chat snippets to external AI inference.
 */
export function redactSensitiveData(input: string): { sanitized: string; redacted: boolean } {
  let sanitized = input;
  let redacted = false;

  const patterns: Array<[RegExp, string]> = [
    [/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_API_KEY]'],
    [/\bsk-[0-9A-Za-z_-]{16,}\b/g, '[REDACTED_SECRET_KEY]'],
    [/\bghp_[0-9A-Za-z]{20,}\b/g, '[REDACTED_GITHUB_TOKEN]'],
    [/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]'],
    [/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED_TOKEN]'],
    [/\b(?:\d[ -]*?){13,16}\b/g, '[REDACTED_CARD_NUMBER]'],
    [/\b\d{3}-\d{2}-\d{4}\b/g, '[REDACTED_SSN]'],
  ];

  for (const [regex, replacement] of patterns) {
    if (regex.test(sanitized)) {
      redacted = true;
      sanitized = sanitized.replace(regex, replacement);
    }
  }

  return { sanitized, redacted };
}
