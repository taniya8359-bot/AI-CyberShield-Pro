import { useState } from 'react';
import { Check, Cloud, Copy, FileCode2, GitBranch, Shield } from 'lucide-react';

type DocTab = 'architecture' | 'github' | 'aws' | 'quota';

function CopyBlock({ title, code }: { title: string; code: string }) {
  const [copied, setCopied] = useState(false);

  function handleCopy() {
    void navigator.clipboard.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="border border-[#8B5CF6]/20 rounded-xl overflow-hidden">
      <div className="px-4 py-2.5 bg-[#080810] border-b border-[#8B5CF6]/15 flex items-center justify-between gap-4">
        <span className="text-xs font-medium font-mono text-[#A855F7]">{title}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#A1A1B5] hover:text-white cursor-pointer"
        >
          {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
      <pre className="p-4 text-xs font-mono text-[#E4E4F0] bg-[#0B0B14] overflow-x-auto leading-relaxed">
        {code}
      </pre>
    </div>
  );
}

export function DocsDeploymentPanel() {
  const [tab, setTab] = useState<DocTab>('architecture');

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-1 p-1 bg-[#080810] border border-[#8B5CF6]/20 rounded-xl w-fit">
        {(
          [
            { id: 'architecture', label: 'Architecture', Icon: FileCode2 },
            { id: 'github', label: 'GitHub Export', Icon: GitBranch },
            { id: 'aws', label: 'AWS Configs', Icon: Cloud },
            { id: 'quota', label: 'Quota & Security', Icon: Shield },
          ] as const
        ).map(({ id, label, Icon }) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`inline-flex items-center gap-1.5 min-h-[38px] px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              tab === id
                ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                : 'text-[#A1A1B5] hover:text-white'
            }`}
          >
            <Icon className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      <div className="cs-card p-5 sm:p-6 space-y-6">
        {tab === 'architecture' && (
          <div className="space-y-5">
            <div className="space-y-2">
              <h3 className="text-base font-semibold text-white">
                Single-Repository Full-Stack Structure
              </h3>
              <p className="text-sm text-[#A1A1B5] leading-relaxed">
                Frontend React components, Express API routes, deterministic cybersecurity rules, Gemini Interactions API integration, CI workflow, and AWS deployment manifests all live in one repository.
              </p>
            </div>

            <CopyBlock
              title="Repository Layout"
              code={`ai-cybershield/
├── server.ts                      # Express server (port 3000) + Vite middleware / static dist
├── server/
│   ├── securityEngine.ts          # Deterministic URL, phishing & defensive playbook rules
│   ├── geminiService.ts           # Server-side @google/genai (gemini-4-hydrogen) + fallback
│   └── cache.ts                   # LRU+TTL response cache, RPM guard & secret redaction
├── src/
│   ├── App.tsx                    # Responsive CyberShield workbench shell
│   ├── types/security.ts          # Shared TypeScript interfaces
│   └── components/                # Overview, URL, Phishing/Email, Assistant, Reports, Settings
├── aws/
│   ├── apprunner.yaml             # AWS App Runner deployment config (approval required)
│   └── ecs-task-definition.json   # AWS ECS Fargate task template using Secrets Manager
├── .github/workflows/ci.yml       # TypeScript lint, production build & secret check CI
├── Dockerfile                     # Multi-stage production container (non-root user)
└── README.md`}
            />
          </div>
        )}

        {tab === 'github' && (
          <div className="space-y-5">
            <div className="space-y-2">
              <h3 className="text-base font-semibold text-white">Exporting & Saving to GitHub</h3>
              <p className="text-sm text-[#A1A1B5] leading-relaxed">
                Push directly from AI Studio or via Git CLI. Secret exclusion is already enforced in <code className="font-mono text-xs text-[#A855F7]">.gitignore</code> so <code className="font-mono text-xs text-[#A855F7]">.env*</code> files are never committed.
              </p>
            </div>

            <CopyBlock
              title="Git CLI Push Workflow"
              code={`git status
git init
git add .
git commit -m "feat: AI CyberShield dashboard"
git branch -M main
git remote add origin https://github.com/<your-username>/ai-cybershield.git
git push -u origin main`}
            />
          </div>
        )}

        {tab === 'aws' && (
          <div className="space-y-5">
            <div className="space-y-2">
              <h3 className="text-base font-semibold text-white">
                AWS Deployment Templates (Ready for Approval)
              </h3>
              <p className="text-sm text-[#A1A1B5] leading-relaxed">
                Includes production-ready <code className="font-mono text-xs text-[#A855F7]">Dockerfile</code>, <code className="font-mono text-xs text-[#A855F7]">aws/apprunner.yaml</code>, and <code className="font-mono text-xs text-[#A855F7]">aws/ecs-task-definition.json</code>. No cloud resources are provisioned automatically.
              </p>
            </div>

            <CopyBlock
              title="Local Container Build & Verification"
              code={`docker build -t ai-cybershield .
docker run --rm -p 3000:3000 -e GEMINI_API_KEY="your_server_key" ai-cybershield`}
            />

            <CopyBlock
              title="Store GEMINI_API_KEY in AWS Secrets Manager"
              code={`aws secretsmanager create-secret \\
  --name ai-cybershield/gemini-api-key \\
  --secret-string '{"GEMINI_API_KEY":"your-key-here"}'`}
            />
          </div>
        )}

        {tab === 'quota' && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
            <div className="cs-panel p-4 space-y-1.5">
              <h3 className="font-semibold text-white">1. Server-Only Credentials</h3>
              <p className="text-xs text-[#A1A1B5] leading-relaxed">
                <code className="font-mono text-[#A855F7]">GEMINI_API_KEY</code> is read exclusively in <code className="font-mono text-[#A855F7]">server/geminiService.ts</code> and never sent to browsers.
              </p>
            </div>
            <div className="cs-panel p-4 space-y-1.5">
              <h3 className="font-semibold text-white">2. Zero-Fetch SSRF Prevention</h3>
              <p className="text-xs text-[#A1A1B5] leading-relaxed">
                The URL analyzer never sends outbound HTTP requests to untrusted URLs, blocking SSRF against cloud metadata IPs.
              </p>
            </div>
            <div className="cs-panel p-4 space-y-1.5">
              <h3 className="font-semibold text-white">3. LRU+TTL Cache & Low Thinking</h3>
              <p className="text-xs text-[#A1A1B5] leading-relaxed">
                Identical queries hit a 30-minute server cache; fresh AI calls use <code className="font-mono text-[#A855F7]">gemini-4-hydrogen</code> with <code className="font-mono text-[#A855F7]">thinking_level: &quot;low&quot;</code>.
              </p>
            </div>
            <div className="cs-panel p-4 space-y-1.5">
              <h3 className="font-semibold text-white">4. Automatic 429 Cooldown Fallback</h3>
              <p className="text-xs text-[#A1A1B5] leading-relaxed">
                On HTTP 429 or RPM guard limit, CyberShield enters a 60s cooldown and transparently serves deterministic rule-based explanations.
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
