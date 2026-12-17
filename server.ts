import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express from 'express';
import type { AnalysisMode, PhishingAnalysisResult, UrlAnalysisResult } from './src/types/security.ts';
import {
  analysisCache,
  enrichPhishingWithAi,
  enrichUrlWithAi,
  getQuotaStats,
  runDefensiveAssistant,
} from './server/geminiService.ts';
import { analyzePhishingDeterministic, analyzeUrlDeterministic } from './server/securityEngine.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT) || 3000;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

function normalizeMode(value: unknown): AnalysisMode {
  return value === 'rule-only' ? 'rule-only' : 'auto';
}

export async function createApp() {
  const app = express();
  app.set('trust proxy', 1);

  // Baseline security headers (omitting X-Frame-Options so iframe preview works cleanly)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  app.use(express.json({ limit: '256kb' }));

  // Health & real quota conservation status
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'AI CyberShield',
      timestamp: new Date().toISOString(),
      quota: getQuotaStats(),
    });
  });

  // Clear server-side analysis cache (useful during testing)
  app.post('/api/cache/clear', (_req, res) => {
    analysisCache.clear();
    res.json({
      cleared: true,
      quota: getQuotaStats(),
    });
  });

  // URL Structural & AI Security Analyzer (zero outbound SSRF fetch)
  app.post('/api/analyze/url', async (req, res) => {
    try {
      const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
      const mode = normalizeMode(req.body?.mode);

      if (!rawUrl || rawUrl.length > 2048) {
        return res.status(400).json({
          error: 'Please provide a valid URL string between 1 and 2048 characters.',
        });
      }

      const deterministic = analyzeUrlDeterministic(rawUrl);
      const ai = await enrichUrlWithAi(deterministic, mode);

      const result: UrlAnalysisResult = {
        ...deterministic,
        aiExplanation: ai.aiExplanation,
        analysisSource: ai.analysisSource,
        fallbackReason: ai.fallbackReason,
        redactedForAi: ai.redactedForAi,
      };

      return res.json({
        result,
        quota: getQuotaStats(),
      });
    } catch (err) {
      console.error('URL analysis error:', err);
      return res.status(500).json({ error: 'Unable to complete URL analysis.' });
    }
  });

  // Phishing & Social Engineering Detector
  app.post('/api/analyze/phishing', async (req, res) => {
    try {
      const sender = typeof req.body?.sender === 'string' ? req.body.sender.slice(0, 320) : '';
      const subject = typeof req.body?.subject === 'string' ? req.body.subject.slice(0, 400) : '';
      const body = typeof req.body?.body === 'string' ? req.body.body.trim() : '';
      const headers = typeof req.body?.headers === 'string' ? req.body.headers.slice(0, 4000) : '';
      const mode = normalizeMode(req.body?.mode);

      if (!body || body.length > 15000) {
        return res.status(400).json({
          error: 'Please paste message content between 1 and 15,000 characters.',
        });
      }

      const deterministic = analyzePhishingDeterministic({ sender, subject, body, headers });
      const ai = await enrichPhishingWithAi(deterministic, body, mode);

      const result: PhishingAnalysisResult = {
        ...deterministic,
        aiExplanation: ai.aiExplanation,
        analysisSource: ai.analysisSource,
        fallbackReason: ai.fallbackReason,
        redactedForAi: ai.redactedForAi,
      };

      return res.json({
        result,
        quota: getQuotaStats(),
      });
    } catch (err) {
      console.error('Phishing analysis error:', err);
      return res.status(500).json({ error: 'Unable to complete phishing analysis.' });
    }
  });

  // Defensive Security Assistant
  app.post('/api/assistant/chat', async (req, res) => {
    try {
      const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
      const mode = normalizeMode(req.body?.mode);
      const rawHistory = Array.isArray(req.body?.history) ? req.body.history : [];

      if (!message || message.length > 4000) {
        return res.status(400).json({
          error: 'Please enter a question between 1 and 4,000 characters.',
        });
      }

      const history = rawHistory
        .filter(
          (item: unknown): item is { role: 'user' | 'assistant'; content: string } =>
            Boolean(item) &&
            typeof item === 'object' &&
            ((item as { role?: unknown }).role === 'user' || (item as { role?: unknown }).role === 'assistant') &&
            typeof (item as { content?: unknown }).content === 'string'
        )
        .slice(-6);

      const response = await runDefensiveAssistant(message, history, mode);

      return res.json({
        message: {
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          ...response,
        },
        quota: getQuotaStats(),
      });
    } catch (err) {
      console.error('Assistant error:', err);
      return res.status(500).json({ error: 'Unable to process security assistant request.' });
    }
  });

  if (!IS_PRODUCTION) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  return app;
}

const isDirectExecution = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectExecution) {
  createApp()
    .then((app) => {
      app.listen(PORT, '0.0.0.0', () => {
        console.log(`AI CyberShield server listening on http://0.0.0.0:${PORT}`);
      });
    })
    .catch((err) => {
      console.error('Failed to start AI CyberShield server:', err);
      process.exit(1);
    });
}
