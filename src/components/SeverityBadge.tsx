import { AlertCircle, AlertTriangle, CheckCircle2, Cpu, Database, Info, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { AnalysisSource, RiskSeverity } from '../types/security';

export function getSeverityMeta(severity: RiskSeverity) {
  switch (severity) {
    case 'critical':
      return {
        label: 'Critical Risk',
        textClass: 'text-red-400',
        dotClass: 'bg-red-500',
        barClass: 'bg-gradient-to-r from-red-500 to-fuchsia-500',
        Icon: ShieldAlert,
      };
    case 'high':
      return {
        label: 'High Risk',
        textClass: 'text-red-400',
        dotClass: 'bg-red-400',
        barClass: 'bg-gradient-to-r from-red-500 to-purple-500',
        Icon: AlertCircle,
      };
    case 'medium':
      return {
        label: 'Moderate Risk',
        textClass: 'text-amber-400',
        dotClass: 'bg-amber-400',
        barClass: 'bg-gradient-to-r from-amber-500 to-violet-500',
        Icon: AlertTriangle,
      };
    case 'low':
      return {
        label: 'Low Risk',
        textClass: 'text-violet-400',
        dotClass: 'bg-violet-400',
        barClass: 'bg-gradient-to-r from-violet-500 to-purple-500',
        Icon: Info,
      };
    case 'safe':
      return {
        label: 'Nominal / Safe',
        textClass: 'text-emerald-400',
        dotClass: 'bg-emerald-400',
        barClass: 'bg-gradient-to-r from-emerald-500 to-teal-400',
        Icon: ShieldCheck,
      };
  }
}

export function SeverityText({ severity }: { severity: RiskSeverity }) {
  const { label, textClass, Icon } = getSeverityMeta(severity);
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold whitespace-nowrap shrink-0 ${textClass}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

export function SourceMetadataLine({
  source,
  fallbackReason,
  redactedForAi,
}: {
  source: AnalysisSource;
  fallbackReason?: string;
  redactedForAi?: boolean;
}) {
  const sourceLabel =
    source === 'gemini'
      ? 'Gemini AI explanation'
      : source === 'cache'
        ? 'Served from server cache (0 AI quota used)'
        : source === 'rule-only'
          ? 'Rule-only mode (0 AI quota used)'
          : 'Deterministic rule-based fallback';

  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center gap-2 text-xs text-[#A1A1B5]">
        {source === 'gemini' ? (
          <Cpu className="w-3.5 h-3.5 text-[#A855F7] shrink-0" aria-hidden="true" />
        ) : source === 'cache' ? (
          <Database className="w-3.5 h-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
        ) : (
          <CheckCircle2 className="w-3.5 h-3.5 text-[#8B5CF6] shrink-0" aria-hidden="true" />
        )}
        <span className="font-medium text-white">{sourceLabel}</span>
        {redactedForAi && (
          <>
            <span aria-hidden="true">·</span>
            <span>Sensitive tokens redacted prior to AI call</span>
          </>
        )}
      </div>
      {fallbackReason && (
        <p className="text-xs text-amber-300/90 leading-relaxed">
          {fallbackReason}
        </p>
      )}
    </div>
  );
}
