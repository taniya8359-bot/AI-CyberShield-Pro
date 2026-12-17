import crypto from 'node:crypto';
import type {
  AiExplanation,
  ExtractedUrlSummary,
  PhishingAnalysisResult,
  RiskSeverity,
  SecurityFinding,
  UrlAnalysisResult,
  UrlAnatomy,
} from '../src/types/security.ts';

const HIGH_RISK_TLDS = new Set([
  'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click',
  'loan', 'work', 'cam', 'cfd', 'rest', 'icu', 'buzz', 'fit', 'monster',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'ow.ly', 'cutt.ly',
  'buff.ly', 'shorturl.at', 'rebrand.ly', 'lnkd.in',
]);

const PROTECTED_BRANDS: Array<{ brand: string; officialDomains: string[] }> = [
  { brand: 'paypal', officialDomains: ['paypal.com', 'paypal.me'] },
  { brand: 'microsoft', officialDomains: ['microsoft.com', 'live.com', 'office.com', 'office365.com', 'microsoftonline.com'] },
  { brand: 'google', officialDomains: ['google.com', 'accounts.google.com', 'gmail.com', 'googleapis.com'] },
  { brand: 'apple', officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'amazon', officialDomains: ['amazon.com', 'aws.amazon.com', 'amazonaws.com'] },
  { brand: 'github', officialDomains: ['github.com', 'githubusercontent.com'] },
  { brand: 'okta', officialDomains: ['okta.com'] },
  { brand: 'docusign', officialDomains: ['docusign.com', 'docusign.net'] },
  { brand: 'chase', officialDomains: ['chase.com'] },
  { brand: 'wellsfargo', officialDomains: ['wellsfargo.com'] },
  { brand: 'bankofamerica', officialDomains: ['bankofamerica.com'] },
  { brand: 'coinbase', officialDomains: ['coinbase.com'] },
  { brand: 'binance', officialDomains: ['binance.com'] },
  { brand: 'netflix', officialDomains: ['netflix.com'] },
  { brand: 'dropbox', officialDomains: ['dropbox.com'] },
  { brand: 'stripe', officialDomains: ['stripe.com'] },
];

const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'proton.me',
  'protonmail.com', 'aol.com', 'icloud.com', 'mail.com', 'yandex.com',
]);

const REDIRECT_PARAM_KEYS = new Set([
  'redirect', 'redirect_uri', 'redirect_url', 'next', 'url', 'target',
  'dest', 'destination', 'return', 'returnurl', 'return_to', 'continue', 'goto',
]);

const EXECUTABLE_EXTENSIONS = [
  '.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.hta', '.iso', '.img', '.lnk', '.apk', '.msi',
];

function scoreToSeverity(score: number): RiskSeverity {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  if (score >= 10) return 'low';
  return 'safe';
}

function severityToVerdict(severity: RiskSeverity, context: 'url' | 'phishing'): string {
  if (context === 'url') {
    switch (severity) {
      case 'critical':
        return 'Critical Risk — Do Not Open';
      case 'high':
        return 'High Risk — Likely Malicious or Deceptive';
      case 'medium':
        return 'Moderate Risk — Verify Domain Before Proceeding';
      case 'low':
        return 'Low Risk — Minor Hygiene Flags';
      case 'safe':
        return 'No Structural Threats Detected';
    }
  }
  switch (severity) {
    case 'critical':
      return 'Critical Phishing Indicators Detected';
    case 'high':
      return 'High Probability Phishing / Social Engineering';
    case 'medium':
      return 'Suspicious Message — Verify Out-of-Band';
    case 'low':
      return 'Low Risk — Minor Trust Signals to Double-Check';
    case 'safe':
      return 'No Obvious Phishing Indicators Detected';
  }
}

function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (!clean || /^(\d{1,3}\.){3}\d{1,3}$/.test(clean) || clean.includes(':')) {
    return clean;
  }
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const secondLevelSuffixes = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac']);
  const last = parts[parts.length - 1];
  const secondLast = parts[parts.length - 2];
  if (last.length === 2 && secondLevelSuffixes.has(secondLast) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

function shannonEntropy(str: string): number {
  if (!str) return 0;
  const counts = new Map<string, number>();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function analyzeUrlDeterministic(rawInput: string): Omit<UrlAnalysisResult, 'aiExplanation' | 'analysisSource' | 'fallbackReason' | 'redactedForAi'> {
  const trimmed = rawInput.trim();
  const findings: SecurityFinding[] = [];
  let riskScore = 0;

  const lowerTrimmed = trimmed.toLowerCase();

  // Check dangerous non-web schemes immediately
  if (/^(javascript|data|vbscript|file):/i.test(lowerTrimmed)) {
    const scheme = lowerTrimmed.split(':')[0] + ':';
    findings.push({
      id: 'dangerous-scheme',
      title: 'Executable or local URI scheme detected',
      severity: 'critical',
      category: 'Protocol Security',
      detail: `The "${scheme}" scheme can execute scripts or access unintended resources instead of navigating to a standard web page.`,
      evidence: trimmed.slice(0, 80),
    });
    riskScore = 95;
    const anatomy: UrlAnatomy = {
      protocol: scheme,
      hostname: 'none',
      registrableDomain: 'none',
      port: '',
      pathname: trimmed.slice(scheme.length, 60),
      queryParamCount: 0,
      subdomainCount: 0,
      hasCredentials: false,
      isIpLiteral: false,
      isPunycode: false,
      urlLength: trimmed.length,
    };
    return {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      inputUrl: rawInput,
      normalizedUrl: trimmed,
      anatomy,
      riskScore,
      severity: 'critical',
      verdict: severityToVerdict('critical', 'url'),
      findings,
      recommendedActions: [
        'Do not click, paste into the browser address bar, or open this link.',
        'Treat the message or webpage containing this URI as a script-injection or phishing attempt.',
      ],
    };
  }

  let normalizedUrl = trimmed;
  let inferredProtocol = false;
  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(normalizedUrl)) {
    normalizedUrl = `https://${normalizedUrl}`;
    inferredProtocol = true;
  }

  let parsed: URL;
  try {
    parsed = new URL(normalizedUrl);
  } catch {
    findings.push({
      id: 'malformed-url',
      title: 'Malformed or obfuscated URL structure',
      severity: 'high',
      category: 'Syntax Integrity',
      detail: 'The input could not be parsed as a valid standard web URL, which often indicates intentional obfuscation or broken formatting.',
      evidence: trimmed.slice(0, 100),
    });
    const anatomy: UrlAnatomy = {
      protocol: 'unknown',
      hostname: 'unparseable',
      registrableDomain: 'unparseable',
      port: '',
      pathname: '/',
      queryParamCount: 0,
      subdomainCount: 0,
      hasCredentials: false,
      isIpLiteral: false,
      isPunycode: false,
      urlLength: trimmed.length,
    };
    return {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      inputUrl: rawInput,
      normalizedUrl: trimmed,
      anatomy,
      riskScore: 65,
      severity: 'high',
      verdict: severityToVerdict('high', 'url'),
      findings,
      recommendedActions: [
        'Verify the link directly from an official bookmark rather than clicking malformed text.',
      ],
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const registrableDomain = getRegistrableDomain(hostname);
  const labels = hostname.split('.').filter(Boolean);
  const tld = labels.length > 1 ? labels[labels.length - 1] : '';
  const isIpLiteral = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.startsWith('[') || /^0x[0-9a-f]+$/i.test(hostname) || /^\d{8,12}$/.test(hostname);
  const isPunycode = hostname.includes('xn--') || /[^\x00-\x7F]/.test(trimmed);
  const hasCredentials = Boolean(parsed.username || parsed.password);
  const subdomainCount = Math.max(0, labels.length - (registrableDomain.split('.').length));

  // 1. Unencrypted HTTP check
  if (parsed.protocol === 'http:') {
    riskScore += 18;
    findings.push({
      id: 'insecure-http',
      title: 'Unencrypted HTTP transport',
      severity: 'medium',
      category: 'Transport Security',
      detail: 'Traffic over HTTP is unencrypted and can be intercepted or modified in transit. Legitimate login and payment portals use HTTPS.',
      evidence: parsed.protocol,
    });
  } else if (inferredProtocol) {
    findings.push({
      id: 'inferred-https',
      title: 'Protocol omitted in input',
      severity: 'low',
      category: 'Transport Security',
      detail: 'No scheme was provided; evaluated under HTTPS, though the original link might force unencrypted HTTP if clicked.',
    });
  }

  // 2. Embedded credentials trick (https://google.com@evil.com)
  if (hasCredentials) {
    riskScore += 42;
    findings.push({
      id: 'embedded-credentials',
      title: 'Embedded userinfo credentials before "@"',
      severity: 'critical',
      category: 'Deceptive Routing',
      detail: `URLs containing "@" can trick readers into thinking the site is "${parsed.username}", while the browser actually connects to "${hostname}".`,
      evidence: `${parsed.username}@${hostname}`,
    });
  }

  // 3. IP literal or integer/hex host obfuscation
  if (isIpLiteral) {
    riskScore += 35;
    findings.push({
      id: 'ip-literal-host',
      title: 'Raw IP or numeric host instead of domain name',
      severity: 'high',
      category: 'Host Identity',
      detail: 'Public consumer services rarely serve login or download pages from raw IP addresses; attackers use IP literals to evade domain reputation filters.',
      evidence: hostname,
    });
  }

  // 4. Punycode / IDN homograph check
  if (isPunycode) {
    riskScore += 30;
    findings.push({
      id: 'punycode-homograph',
      title: 'Internationalized / Punycode characters in hostname',
      severity: 'high',
      category: 'Homograph Risk',
      detail: 'Contains "xn--" Punycode or non-ASCII characters that can visually mimic Latin letters (e.g., Cyrillic lookalikes) to spoof trusted brands.',
      evidence: hostname,
    });
  }

  // 5. Brand impersonation in subdomains or lookalike domains
  const normalizedHostForLookalike = hostname
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');

  for (const { brand, officialDomains } of PROTECTED_BRANDS) {
    const isOfficial = officialDomains.some(
      (official) => hostname === official || hostname.endsWith(`.${official}`)
    );
    if (isOfficial) continue;

    if (hostname.includes(brand) || normalizedHostForLookalike.includes(brand)) {
      riskScore += 38;
      findings.push({
        id: `brand-impersonation-${brand}`,
        title: `Possible ${brand.charAt(0).toUpperCase() + brand.slice(1)} brand impersonation`,
        severity: 'high',
        category: 'Brand Spoofing',
        detail: `The hostname references or visually mimics "${brand}", but the registrable domain "${registrableDomain}" is not an official ${brand} domain.`,
        evidence: registrableDomain,
      });
      break;
    }

    // Typosquatting edit distance check on the main domain label
    const domainCore = registrableDomain.split('.')[0] ?? '';
    if (domainCore.length >= 5 && Math.abs(domainCore.length - brand.length) <= 2) {
      const dist = levenshtein(domainCore, brand);
      if (dist > 0 && dist <= 2) {
        riskScore += 32;
        findings.push({
          id: `typosquat-${brand}`,
          title: `Lookalike typosquatting domain near "${brand}"`,
          severity: 'high',
          category: 'Typosquatting',
          detail: `Domain label "${domainCore}" differs from "${brand}" by only ${dist} character edit(s), a common credential-phishing pattern.`,
          evidence: registrableDomain,
        });
        break;
      }
    }
  }

  // 6. High-risk / frequently abused TLD
  if (HIGH_RISK_TLDS.has(tld)) {
    riskScore += 18;
    findings.push({
      id: 'high-risk-tld',
      title: `Frequently abused top-level domain (.${tld})`,
      severity: 'medium',
      category: 'Domain Reputation',
      detail: `The ".${tld}" TLD has elevated abuse rates in phishing campaigns, or (for .zip/.mov) can be confused with file extensions.`,
      evidence: `.${tld}`,
    });
  }

  // 7. Excessive subdomain depth
  if (subdomainCount >= 3) {
    riskScore += 16;
    findings.push({
      id: 'excessive-subdomains',
      title: 'Deeply nested subdomain chain',
      severity: 'medium',
      category: 'Host Structure',
      detail: `Hostname uses ${subdomainCount} subdomain levels to push the actual registrable domain ("${registrableDomain}") out of view on mobile screens.`,
      evidence: hostname,
    });
  }

  // 8. URL Shortener
  if (URL_SHORTENERS.has(registrableDomain)) {
    riskScore += 20;
    findings.push({
      id: 'url-shortener',
      title: 'Destination obscured behind URL shortener',
      severity: 'medium',
      category: 'Destination Transparency',
      detail: `"${registrableDomain}" hides the true landing domain until redirection occurs. Expand or verify before trusting.`,
      evidence: registrableDomain,
    });
  }

  // 9. Open redirect parameters
  for (const [key, val] of parsed.searchParams.entries()) {
    if (REDIRECT_PARAM_KEYS.has(key.toLowerCase()) && /https?:\/\//i.test(val)) {
      riskScore += 22;
      findings.push({
        id: `open-redirect-${key}`,
        title: `Nested redirect target in "${key}" parameter`,
        severity: 'medium',
        category: 'Redirect Chaining',
        detail: `The query parameter "${key}" forwards users to another external URL, which can abuse trusted domains to bounce victims to phishing sites.`,
        evidence: `${key}=${val.slice(0, 60)}`,
      });
      break;
    }
  }

  // 10. Suspicious path keywords & executable payloads
  const fullPathLower = (parsed.pathname + parsed.search).toLowerCase();
  const matchedExec = EXECUTABLE_EXTENSIONS.find((ext) => parsed.pathname.toLowerCase().endsWith(ext));
  if (matchedExec) {
    riskScore += 32;
    findings.push({
      id: 'executable-payload',
      title: `Direct link to potentially dangerous file type (${matchedExec})`,
      severity: 'high',
      category: 'Payload Risk',
      detail: `Links ending in "${matchedExec}" can trigger malware execution or drive-by downloads if opened.`,
      evidence: parsed.pathname,
    });
  }

  const lureKeywords = ['login', 'signin', 'verify', 'verification', 'wallet', 'suspend', 'unlock', 'webscr', 'update-billing', 'mfa', 'sso'];
  const matchedLures = lureKeywords.filter((kw) => fullPathLower.includes(kw));
  if (matchedLures.length > 0 && riskScore >= 15) {
    riskScore += 14;
    findings.push({
      id: 'credential-lure-path',
      title: 'Authentication or account-recovery keywords in path',
      severity: 'medium',
      category: 'Lure Pattern',
      detail: `Path contains account-action keywords (${matchedLures.slice(0, 4).join(', ')}) combined with other structural anomalies.`,
      evidence: parsed.pathname.slice(0, 80),
    });
  }

  // 11. Non-standard port
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    riskScore += 18;
    findings.push({
      id: 'non-standard-port',
      title: `Non-standard network port (:${parsed.port})`,
      severity: 'medium',
      category: 'Network Exposure',
      detail: `Standard public web apps run on ports 80/443. Port :${parsed.port} is often seen on temporary infrastructure or compromised servers.`,
      evidence: `:${parsed.port}`,
    });
  }

  // 12. Excessive length or high entropy
  const hostEntropy = shannonEntropy(hostname.replace(/\./g, ''));
  if (trimmed.length > 140 || hostEntropy > 3.9) {
    riskScore += 10;
    findings.push({
      id: 'high-entropy-or-length',
      title: 'High hostname randomness or excessive URL length',
      severity: 'low',
      category: 'Obfuscation',
      detail: `URL length (${trimmed.length} chars) or hostname character entropy (${hostEntropy.toFixed(2)}) suggests automated campaign links or tracking obfuscation.`,
    });
  }

  riskScore = Math.min(100, riskScore);
  const severity = scoreToSeverity(riskScore);

  if (findings.length === 0) {
    findings.push({
      id: 'clean-structure',
      title: 'Standard HTTPS domain structure',
      severity: 'safe',
      category: 'Baseline Check',
      detail: `Uses HTTPS on "${registrableDomain}" with no IP literals, Punycode homographs, brand-spoofing subdomains, or executable payload extensions detected.`,
    });
  }

  const recommendedActions: string[] = [];
  if (severity === 'critical' || severity === 'high') {
    recommendedActions.push('Do not click this URL or enter credentials on the destination page.');
    recommendedActions.push(`Navigate manually to the official service domain instead of "${registrableDomain}".`);
    recommendedActions.push('If this link arrived in an email or chat, report it to your security team and delete the message.');
  } else if (severity === 'medium') {
    recommendedActions.push('Verify the sender and registrable domain out-of-band before signing in.');
    recommendedActions.push('If shortened or redirected, inspect the final destination in a safe sandbox or browser preview.');
  } else {
    recommendedActions.push('Confirm the domain spelling in your browser address bar before submitting sensitive data.');
    recommendedActions.push('Use a password manager or passkey so credentials will not autofill on lookalike domains.');
  }

  const anatomy: UrlAnatomy = {
    protocol: parsed.protocol,
    hostname,
    registrableDomain,
    port: parsed.port || (parsed.protocol === 'https:' ? '443 (default)' : '80 (default)'),
    pathname: parsed.pathname || '/',
    queryParamCount: Array.from(parsed.searchParams.keys()).length,
    subdomainCount,
    hasCredentials,
    isIpLiteral,
    isPunycode,
    urlLength: trimmed.length,
  };

  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    inputUrl: rawInput,
    normalizedUrl,
    anatomy,
    riskScore,
    severity,
    verdict: severityToVerdict(severity, 'url'),
    findings,
    recommendedActions,
  };
}

export function buildUrlFallbackExplanation(
  analysis: Omit<UrlAnalysisResult, 'aiExplanation' | 'analysisSource' | 'fallbackReason' | 'redactedForAi'>
): AiExplanation {
  const topFindings = analysis.findings.slice(0, 3).map((f) => f.title).join('; ');
  return {
    summary: `Rule-based structural inspection scored ${analysis.anatomy.registrableDomain} at ${analysis.riskScore}/100 (${analysis.severity.toUpperCase()}). Key observations: ${topFindings}.`,
    threatScenario:
      analysis.riskScore >= 50
        ? 'Links with these structural traits are commonly used in credential-harvesting portals, lookalike brand spoofs, or malicious payload delivery.'
        : analysis.riskScore >= 25
          ? 'Moderately suspicious attributes such as redirects, unencrypted transport, or obscured destinations warrant manual verification before trusting.'
          : 'No deceptive structural indicators were triggered in static lexical checks, though domain age and live page content should still be verified when entering credentials.',
    verificationSteps: [
      `Inspect the true registrable domain ("${analysis.anatomy.registrableDomain}") right before the first single slash.`,
      'Confirm HTTPS padlock validity and check whether your password manager recognizes the domain.',
      'Access high-value accounts via known bookmarks rather than email or SMS links.',
    ],
    defenderTakeaway: analysis.recommendedActions[0] ?? 'Verify domain ownership before authenticating.',
  };
}

export interface PhishingInput {
  sender?: string;
  subject?: string;
  body: string;
  headers?: string;
}

export function analyzePhishingDeterministic(
  input: PhishingInput
): Omit<PhishingAnalysisResult, 'aiExplanation' | 'analysisSource' | 'fallbackReason' | 'redactedForAi'> {
  const sender = (input.sender ?? '').trim();
  const subject = (input.subject ?? '').trim();
  const body = input.body.trim();
  const headers = (input.headers ?? '').trim();
  const combined = `${subject}\n${body}`.toLowerCase();

  const findings: SecurityFinding[] = [];
  let riskScore = 0;

  // 1. Sender display-name vs domain & brand mismatch
  const emailMatch = sender.match(/([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))/);
  const senderEmail = emailMatch ? emailMatch[1].toLowerCase() : '';
  const senderDomain = emailMatch ? getRegistrableDomain(emailMatch[2]) : '';
  const displayPart = sender.replace(/<[^>]+>/g, '').toLowerCase();

  if (senderDomain) {
    for (const { brand, officialDomains } of PROTECTED_BRANDS) {
      const mentionsBrand = displayPart.includes(brand) || subject.toLowerCase().includes(brand);
      const isOfficialSender = officialDomains.some((d) => senderDomain === d || senderDomain.endsWith(`.${d}`));
      if (mentionsBrand && !isOfficialSender) {
        riskScore += 36;
        findings.push({
          id: `sender-brand-mismatch-${brand}`,
          title: `Display name or subject references "${brand}" from unrelated domain`,
          severity: 'high',
          category: 'Sender Spoofing',
          detail: `Message claims association with "${brand}", but the actual sender domain is "${senderDomain}".`,
          evidence: sender,
        });
        break;
      }
    }

    if (FREE_WEBMAIL_DOMAINS.has(senderDomain) && /\b(security|support|admin|billing|hr|payroll|bank|it desk|compliance)\b/i.test(`${displayPart} ${subject}`)) {
      riskScore += 24;
      findings.push({
        id: 'free-webmail-impersonation',
        title: 'Official or corporate role using consumer webmail domain',
        severity: 'medium',
        category: 'Sender Trust',
        detail: `Sender claims an administrative, billing, or support role while mailing from consumer provider "${senderDomain}".`,
        evidence: senderEmail,
      });
    }
  }

  // 2. Email authentication headers (SPF / DKIM / DMARC / Reply-To mismatch)
  if (headers) {
    const headerLower = headers.toLowerCase();
    if (/spf=(fail|softfail|temperror)/i.test(headerLower)) {
      riskScore += 28;
      findings.push({
        id: 'spf-fail',
        title: 'SPF authentication failure in headers',
        severity: 'high',
        category: 'Header Authentication',
        detail: 'The sending server IP is not authorized by the claimed domain’s SPF DNS record.',
      });
    }
    if (/dkim=(fail|neutral)/i.test(headerLower)) {
      riskScore += 24;
      findings.push({
        id: 'dkim-fail',
        title: 'DKIM signature verification failed',
        severity: 'high',
        category: 'Header Authentication',
        detail: 'Message integrity signature is invalid or missing, indicating tampering or spoofing.',
      });
    }
    if (/dmarc=(fail|none)/i.test(headerLower)) {
      riskScore += 20;
      findings.push({
        id: 'dmarc-fail',
        title: 'DMARC alignment failed or absent',
        severity: 'medium',
        category: 'Header Authentication',
        detail: 'Header "From" domain failed DMARC alignment checks.',
      });
    }
    const replyToMatch = headers.match(/^reply-to:\s*.*?@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/im);
    if (replyToMatch && senderDomain) {
      const replyDomain = getRegistrableDomain(replyToMatch[1]);
      if (replyDomain !== senderDomain) {
        riskScore += 22;
        findings.push({
          id: 'reply-to-mismatch',
          title: 'Reply-To domain differs from From domain',
          severity: 'medium',
          category: 'Routing Anomaly',
          detail: `Replies are routed to "${replyDomain}" instead of "${senderDomain}", a classic Business Email Compromise (BEC) tactic.`,
          evidence: `Reply-To: @${replyDomain}`,
        });
      }
    }
  }

  // 3. Urgency & coercion cues
  const urgencyPhrases = [
    'within 24 hours', 'within 12 hours', 'immediately', 'urgent action', 'account suspended',
    'account will be closed', 'final notice', 'unauthorized login', 'unusual sign-in',
    'legal action', 'expires today', 'suspended due to', 'compromised',
  ];
  const matchedUrgency = urgencyPhrases.filter((p) => combined.includes(p));
  if (matchedUrgency.length > 0) {
    riskScore += Math.min(26, 12 + matchedUrgency.length * 6);
    findings.push({
      id: 'urgency-pressure',
      title: 'High-pressure urgency or fear framing',
      severity: matchedUrgency.length >= 2 ? 'high' : 'medium',
      category: 'Social Engineering',
      detail: `Uses coercive urgency phrases (${matchedUrgency.slice(0, 3).map((p) => `"${p}"`).join(', ')}) to rush victims past normal verification.`,
      evidence: matchedUrgency.slice(0, 3).join(', '),
    });
  }

  // 4. Credential, MFA, or Financial Harvesting
  const harvestingPhrases = [
    'verify your password', 'confirm your password', 'update payment', 'billing information',
    'wire transfer', 'gift card', 'seed phrase', 'recovery phrase', 'reset your mfa',
    'enter your otp', 'one-time passcode', 'social security', 'tax refund', 'click below to verify',
    'login to view document', 'docusign', 'payroll update', 'direct deposit',
  ];
  const matchedHarvest = harvestingPhrases.filter((p) => combined.includes(p));
  if (matchedHarvest.length > 0) {
    riskScore += Math.min(34, 16 + matchedHarvest.length * 8);
    findings.push({
      id: 'credential-or-financial-lure',
      title: 'Credential, MFA, or payment harvesting request',
      severity: 'high',
      category: 'Payload Intent',
      detail: `Requests sensitive authentication or financial actions (${matchedHarvest.slice(0, 3).map((p) => `"${p}"`).join(', ')}).`,
      evidence: matchedHarvest.slice(0, 3).join(', '),
    });
  }

  // 5. Attachment risk mentions
  const riskyAttachmentRegex = /\b[\w-]+\.(html|htm|iso|img|lnk|zip|rar|7z|xlsm|docm|vbs|js|exe|scr|apk)\b/gi;
  const attachmentMatches = body.match(riskyAttachmentRegex) ?? [];
  if (attachmentMatches.length > 0) {
    riskScore += 24;
    findings.push({
      id: 'risky-attachment-reference',
      title: 'High-risk attachment file extension referenced',
      severity: 'high',
      category: 'Malware Delivery',
      detail: `References potentially hazardous attachment types (${Array.from(new Set(attachmentMatches)).slice(0, 3).join(', ')}) often used for HTML smuggling or macro malware.`,
      evidence: attachmentMatches.slice(0, 3).join(', '),
    });
  }

  // 6. Extract and analyze embedded URLs
  const urlMatches = body.match(/https?:\/\/[^\s<>"')\]}]+/gi) ?? [];
  const uniqueUrls = Array.from(new Set(urlMatches)).slice(0, 8);
  const extractedUrls: ExtractedUrlSummary[] = [];

  for (const foundUrl of uniqueUrls) {
    const cleanUrl = foundUrl.replace(/[.,;:!?]+$/, '');
    const urlRes = analyzeUrlDeterministic(cleanUrl);
    extractedUrls.push({
      url: cleanUrl,
      hostname: urlRes.anatomy.hostname,
      riskScore: urlRes.riskScore,
      severity: urlRes.severity,
      topReason: urlRes.findings[0]?.title ?? 'No structural flags',
    });
  }

  const maxUrlScore = extractedUrls.reduce((max, u) => Math.max(max, u.riskScore), 0);
  if (maxUrlScore >= 40) {
    riskScore += Math.round(maxUrlScore * 0.45);
    const worst = extractedUrls.find((u) => u.riskScore === maxUrlScore)!;
    findings.push({
      id: 'suspicious-embedded-url',
      title: 'Suspicious embedded link inside message',
      severity: maxUrlScore >= 70 ? 'critical' : 'high',
      category: 'Embedded Links',
      detail: `Contains link to "${worst.hostname}" (${worst.riskScore}/100 risk): ${worst.topReason}.`,
      evidence: worst.url.slice(0, 80),
    });
  }

  // 7. Generic impersonal greeting combined with account warning
  if (/\b(dear customer|dear user|valued member|dear account holder|attention user)\b/i.test(combined) && (matchedUrgency.length > 0 || matchedHarvest.length > 0)) {
    riskScore += 10;
    findings.push({
      id: 'impersonal-greeting',
      title: 'Generic greeting paired with account-specific alert',
      severity: 'low',
      category: 'Contextual Signal',
      detail: 'Mass phishing campaigns frequently open with generic greetings while claiming urgent account-specific issues.',
    });
  }

  riskScore = Math.min(100, riskScore);
  const severity = scoreToSeverity(riskScore);

  if (findings.length === 0) {
    findings.push({
      id: 'no-phishing-cues',
      title: 'No coercive phishing indicators detected',
      severity: 'safe',
      category: 'Baseline Check',
      detail: 'No obvious spoofing, urgency manipulation, high-risk links, or credential harvesting phrases were matched.',
    });
  }

  const recommendedActions: string[] = [];
  if (severity === 'critical' || severity === 'high') {
    recommendedActions.push('Do not reply, click embedded links, or download attachments.');
    recommendedActions.push('If the message claims to be from a coworker, vendor, or bank, verify via an independent trusted phone number or Slack/Teams channel.');
    recommendedActions.push('Report the message as phishing and reset credentials immediately if any link was clicked.');
  } else if (severity === 'medium') {
    recommendedActions.push('Inspect the full sender email address and Reply-To header before acting.');
    recommendedActions.push('Open the referenced portal via a manual browser bookmark rather than message links.');
  } else {
    recommendedActions.push('Stay cautious with unexpected requests for money, credentials, or MFA codes.');
  }

  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    senderSummary: sender || 'Not provided',
    subjectSummary: subject || 'Not provided',
    riskScore,
    severity,
    verdict: severityToVerdict(severity, 'phishing'),
    findings,
    extractedUrls,
    recommendedActions,
  };
}

export function buildPhishingFallbackExplanation(
  analysis: Omit<PhishingAnalysisResult, 'aiExplanation' | 'analysisSource' | 'fallbackReason' | 'redactedForAi'>
): AiExplanation {
  const topFindings = analysis.findings.slice(0, 3).map((f) => f.title).join('; ');
  return {
    summary: `Rule-based triage scored this message at ${analysis.riskScore}/100 (${analysis.severity.toUpperCase()}). Primary signals: ${topFindings}.`,
    threatScenario:
      analysis.riskScore >= 50
        ? 'This message exhibits classic social-engineering traits designed to bypass skepticism via urgency, domain spoofing, or deceptive links.'
        : analysis.riskScore >= 25
          ? 'Several anomalies warrant out-of-band confirmation before trusting requests or opening links.'
          : 'No prominent phishing patterns matched static rules, though subtle targeted social engineering still requires normal sender verification.',
    verificationSteps: [
      'Check the actual domain after "@" in the From and Reply-To addresses, ignoring the display name.',
      'Hover over links to confirm the registrable domain before clicking.',
      'Verify any payment, wire, or credential change via a previously known phone number.',
    ],
    defenderTakeaway: analysis.recommendedActions[0] ?? 'Verify requests through an independent trusted channel.',
  };
}

export function answerAssistantDeterministic(query: string): { reply: string; checklist: string[] } {
  const q = query.toLowerCase();

  // Defensive guardrail against offensive/exploit prompts
  if (/\b(hack into|exploit|bypass|crack password|ransomware payload|sqlmap|ddos|brute force|keylogger|steal token)\b/i.test(q)) {
    return {
      reply:
        'AI CyberShield operates strictly as a defensive security workbench. I cannot assist with exploitation, credential cracking, or offensive payloads, but I can help you harden systems, analyze indicators, or respond to suspected incidents.',
      checklist: [
        'Describe the defensive control, log anomaly, or vulnerability you want to remediate.',
        'Use the URL Analyzer or Phishing Detector to inspect suspicious artifacts safely.',
      ],
    };
  }

  if (/\b(phish|clicked|suspicious email|scam|bec|spoof)\b/i.test(q)) {
    return {
      reply:
        'If a user may have interacted with a phishing email, prioritize containment within the first 15 minutes: revoke active sessions, rotate credentials from a clean device, and inspect mail forwarding rules for persistence.',
      checklist: [
        'Revoke active SSO/OAuth sessions and refresh tokens for the affected account.',
        'Reset the password and verify MFA devices (remove unknown authenticator/phone entries).',
        'Check mailbox inbox rules and auto-forwarding settings for attacker persistence.',
        'Quarantine matching messages across other mailboxes by sender domain or URL hash.',
      ],
    };
  }

  if (/\b(aws|iam|s3|cloud|ecs|app runner|ec2|secrets manager)\b/i.test(q)) {
    return {
      reply:
        'For AWS workloads, follow least-privilege IAM, keep API keys in AWS Secrets Manager or Parameter Store (never in container images or GitHub), and enforce S3 Block Public Access plus CloudTrail logging.',
      checklist: [
        'Replace long-lived IAM user access keys with short-lived IAM Roles (IRSA / ECS Task Role / App Runner Instance Role).',
        'Store GEMINI_API_KEY in AWS Secrets Manager and inject at runtime as an environment variable.',
        'Enable AWS WAF or rate-limiting in front of public /api/* endpoints to protect free-tier AI quotas.',
        'Restrict security groups to port 443 via HTTPS load balancer/App Runner TLS termination.',
      ],
    };
  }

  if (/\b(url|link|domain|homograph|punycode|redirect|ssrf)\b/i.test(q)) {
    return {
      reply:
        'Suspicious URLs should be inspected lexically before any network fetch. Watch for Punycode ("xn--"), brand names stuffed into subdomains, "@" userinfo tricks, IP literals, and open-redirect query parameters.',
      checklist: [
        'Inspect the registrable domain immediately left of the first single "/".',
        'Avoid fetching untrusted user-supplied URLs from backend servers to prevent SSRF into internal metadata IPs (169.254.169.254).',
        'Use URL Analyzer in CyberShield for zero-fetch structural inspection.',
      ],
    };
  }

  if (/\b(api key|secret|gemini|quota|env|github|leak)\b/i.test(q)) {
    return {
      reply:
        'Keep all private API keys strictly on the backend in environment variables, exclude ".env*" files via .gitignore, and pair response caching with per-minute rate limits to protect free-tier API quotas.',
      checklist: [
        'Never prefix private API keys with VITE_ or NEXT_PUBLIC_ in frontend bundles.',
        'Enable GitHub Secret Scanning and Push Protection on your repository.',
        'Cache identical analysis requests and fall back to deterministic rules on HTTP 429.',
      ],
    };
  }

  return {
    reply:
      'Here is a foundational defensive security checklist tailored to web applications and end-user protection. Ask about a specific topic—such as phishing triage, URL inspection, AWS IAM hardening, XSS/SSRF prevention, or secret hygiene—for targeted guidance.',
    checklist: [
      'Enforce phishing-resistant MFA (passkeys / FIDO2) on admin, email, and GitHub accounts.',
      'Validate and sanitize all untrusted inputs on the server; avoid raw HTML injection.',
      'Keep private secrets in server-side environment variables or a cloud secret manager.',
      'Monitor API usage, apply rate limits, and maintain tested fallback paths for external dependencies.',
    ],
  };
}
