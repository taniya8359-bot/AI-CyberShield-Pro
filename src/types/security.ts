export type RiskSeverity = 'safe' | 'low' | 'medium' | 'high' | 'critical';

export type AnalysisSource = 'gemini' | 'cache' | 'rule-based-fallback' | 'rule-only';

export type AnalysisMode = 'auto' | 'rule-only';

export interface SecurityFinding {
  id: string;
  title: string;
  severity: RiskSeverity;
  category: string;
  detail: string;
  evidence?: string;
}

export interface AiExplanation {
  summary: string;
  threatScenario: string;
  verificationSteps: string[];
  defenderTakeaway: string;
}

export interface UrlAnatomy {
  protocol: string;
  hostname: string;
  registrableDomain: string;
  port: string;
  pathname: string;
  queryParamCount: number;
  subdomainCount: number;
  hasCredentials: boolean;
  isIpLiteral: boolean;
  isPunycode: boolean;
  urlLength: number;
}

export interface UrlAnalysisResult {
  id: string;
  timestamp: string;
  inputUrl: string;
  normalizedUrl: string;
  anatomy: UrlAnatomy;
  riskScore: number;
  severity: RiskSeverity;
  verdict: string;
  findings: SecurityFinding[];
  recommendedActions: string[];
  aiExplanation: AiExplanation;
  analysisSource: AnalysisSource;
  fallbackReason?: string;
  redactedForAi?: boolean;
}

export interface ExtractedUrlSummary {
  url: string;
  hostname: string;
  riskScore: number;
  severity: RiskSeverity;
  topReason: string;
}

export interface PhishingAnalysisResult {
  id: string;
  timestamp: string;
  senderSummary: string;
  subjectSummary: string;
  riskScore: number;
  severity: RiskSeverity;
  verdict: string;
  findings: SecurityFinding[];
  extractedUrls: ExtractedUrlSummary[];
  recommendedActions: string[];
  aiExplanation: AiExplanation;
  analysisSource: AnalysisSource;
  fallbackReason?: string;
  redactedForAi?: boolean;
}

export interface AssistantMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  source?: AnalysisSource;
  fallbackReason?: string;
  checklist?: string[];
}

export interface QuotaStats {
  aiConfigured: boolean;
  modelName: string;
  geminiCalls: number;
  cacheHits: number;
  ruleFallbackCalls: number;
  ruleOnlyCalls: number;
  cacheEntries: number;
  cooldownActive: boolean;
  cooldownRemainingSec: number;
  rpmUsed: number;
  rpmLimit: number;
}

export interface ScanHistoryItem {
  id: string;
  type: 'url' | 'phishing';
  target: string;
  riskScore: number;
  severity: RiskSeverity;
  verdict: string;
  source: AnalysisSource;
  timestamp: string;
  summary: string;
}

export interface UserCheckInProfile {
  id: string;
  name: string;
  email?: string;
  role?: string;
  registeredAt: string;
}

export interface RegisteredUserRecord extends UserCheckInProfile {
  webhookSynced?: boolean;
}

export interface AdminAuthStatus {
  mode: 'env-configured' | 'claimed' | 'unclaimed';
  webhookConfigured: boolean;
}

