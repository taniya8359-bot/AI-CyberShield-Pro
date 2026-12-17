# AI CyberShield Architecture

## System Overview

```
Browser (React + Tailwind)
   │
   │ POST /api/analyze/url
   │ POST /api/analyze/phishing
   │ POST /api/assistant/chat
   │ GET  /api/health
   ▼
Express Server (server.ts, port 3000)
   ├── 1. Input Validation & Security Headers
   ├── 2. Deterministic Rule Engine (server/securityEngine.ts)
   │       ├── Lexical URL parser (zero outbound fetch -> zero SSRF)
   │       ├── Phishing header & social-engineering scorer
   │       └── Defensive-only playbook responder
   ├── 3. Secret Redaction & LRU+TTL Cache (server/cache.ts)
   └── 4. Gemini Integration + Fallback (server/geminiService.ts)
           ├── Uses @google/genai Interactions API (gemini-4-hydrogen)
           ├── Enforces 10 req/min sliding-window guard + 60s 429 cooldown
           └── Falls back transparently to deterministic explanations on error/quota
```

## Key Design Decisions

1. **Zero-Fetch URL Inspection**: Fetching arbitrary user URLs from a backend creates Server-Side Request Forgery (SSRF) risks against internal networks or cloud metadata endpoints (`169.254.169.254`). AI CyberShield inspects URLs purely via structural, lexical, entropy, and brand-impersonation analysis.
2. **Transparent Fallback Provenance**: Every response returns `analysisSource` (`gemini`, `cache`, `rule-based-fallback`, or `rule-only`) and `fallbackReason` so operators always know whether an explanation came from Gemini AI or local deterministic rules.
3. **Privacy-First Redaction**: Before sending message snippets or chat text to Gemini, `redactSensitiveData()` scrubs API keys, GitHub/AWS tokens, Bearer tokens, payment card numbers, and SSN patterns.
