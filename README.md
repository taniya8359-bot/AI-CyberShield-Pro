# AI CyberShield

**AI CyberShield** is a full-stack defensive cybersecurity workbench built with React, Express, TypeScript, Tailwind CSS, and the Gemini Interactions API (`@google/genai`). It provides URL structural analysis, phishing detection, and a defensive security assistant with automatic deterministic rule-based fallback when free-tier API quota is exhausted or unavailable.

## Core Modules

1. **Overview & Session Audit Log (`src/components/OverviewPanel.tsx`)**
   - Displays session scan history (stored locally in `localStorage`), real server quota conservation telemetry (Gemini API calls, cache hits, rule-based fallbacks), and JSON report export.
2. **URL Structural & AI Analyzer (`src/components/UrlAnalyzerPanel.tsx`)**
   - Zero-fetch lexical inspection (never issues outbound server HTTP requests to user-supplied URLs, eliminating SSRF risk).
   - Detects Punycode homographs (`xn--`), IP literals, `@` userinfo deception, brand impersonation in subdomains, typosquatting edit distance, open redirects, high-risk TLDs, and executable payload extensions.
3. **Phishing & Social Engineering Detector (`src/components/PhishingDetectorPanel.tsx`)**
   - Analyzes sender display-name vs. domain mismatches, `SPF`/`DKIM`/`DMARC`/`Reply-To` headers, urgency manipulation, credential/financial harvesting cues, risky attachments, and embedded links.
4. **Defensive Security Assistant (`src/components/AssistantPanel.tsx`)**
   - Strictly defensive Q&A for incident triage, AWS IAM hardening, SSRF/XSS prevention, and secret hygiene with automatic redaction of sensitive tokens before AI inference.
5. **Docs & Deployment Blueprint (`src/components/DocsDeploymentPanel.tsx`)**
   - In-app guide for architecture, GitHub repository setup, and AWS deployment templates.

## Security & Free-Tier Quota Optimization

- **Server-only API keys**: `GEMINI_API_KEY` is accessed exclusively on the backend (`server/geminiService.ts`) and is never sent to browser bundles.
- **LRU + TTL response cache (`server/cache.ts`)**: Identical normalized URLs, messages, and assistant questions are cached in memory for 30 minutes to conserve free-tier quota.
- **Low-cost model & thinking budget**: Uses `gemini-4-hydrogen` with `thinking_level: "low"` and `store: false`.
- **Automatic 429 cooldown & rule-based fallback**: If `RESOURCE_EXHAUSTED` (HTTP 429) or the local RPM limit occurs, CyberShield enters a 60-second cooldown and transparently serves deterministic rule-based explanations.

## Local Development

```bash
npm install
cp .env.example .env
# Add your server-side GEMINI_API_KEY in .env (optional; rule-based fallback works without it)
npm run dev
```

Open `http://localhost:3000`.

## Build & Production Start

```bash
npm run lint
npm run build
NODE_ENV=production npm start
```

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [GitHub Setup & Export Guide](docs/GITHUB_GUIDE.md)
- [AWS Deployment Guide](docs/AWS_DEPLOYMENT.md)
