import { useState } from 'react';
import { Loader2, Shield, UserCheck } from 'lucide-react';
import type { UserCheckInProfile } from '../types/security';

interface WelcomeCheckInModalProps {
  onComplete: (profile: UserCheckInProfile, totalUsers: number) => void;
}

const ROLE_OPTIONS = [
  'Security Analyst',
  'Software Engineer',
  'IT / Cloud Admin',
  'Student / Researcher',
  'Founder / Product',
  'Other',
];

export function WelcomeCheckInModal({ onComplete }: WelcomeCheckInModalProps) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const cleanName = name.trim();
    if (!cleanName) {
      setError('Please enter your name to continue.');
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/users/checkin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: cleanName,
          email: email.trim() || undefined,
          role: role.trim() || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Unable to register check-in.');
      }
      onComplete(data.user as UserCheckInProfile, Number(data.totalUsers) || 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save your check-in.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-panel-enter"
      role="dialog"
      aria-modal="true"
      aria-labelledby="welcome-checkin-title"
    >
      <div className="w-full max-w-md cs-card border border-[#8B5CF6]/35 p-6 sm:p-7 space-y-5 shadow-[0_0_50px_-12px_rgba(139,92,246,0.55)]">
        <div className="flex items-start gap-3.5">
          <span className="flex items-center justify-center w-11 h-11 rounded-xl bg-gradient-to-br from-[#8B5CF6] to-[#A855F7] text-white shadow-[0_0_24px_-4px_rgba(139,92,246,0.75)] shrink-0">
            <Shield className="w-5 h-5" aria-hidden="true" />
          </span>
          <div className="space-y-1">
            <h2 id="welcome-checkin-title" className="text-xl font-semibold text-white">
              Welcome to AI CyberShield
            </h2>
            <p className="text-xs text-[#A1A1B5] leading-relaxed">
              Quick one-time check-in before launching your defensive security workbench.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="checkin-name" className="block text-xs font-medium text-white">
              Your Name <span className="text-[#A855F7]">*</span>
            </label>
            <input
              id="checkin-name"
              type="text"
              autoFocus
              required
              maxLength={80}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Alex Rivera"
              className="cs-input w-full min-h-[44px] px-3.5 py-2.5 text-sm"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="checkin-email" className="block text-xs font-medium text-[#A1A1B5]">
              Email Address <span className="text-[#71718A]">(optional)</span>
            </label>
            <input
              id="checkin-email"
              type="email"
              maxLength={120}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="alex@company.com"
              className="cs-input w-full min-h-[44px] px-3.5 py-2.5 text-sm"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="checkin-role" className="block text-xs font-medium text-[#A1A1B5]">
              Role <span className="text-[#71718A]">(optional)</span>
            </label>
            <select
              id="checkin-role"
              value={role}
              onChange={(e) => setRole(e.target.value)}
              className="cs-input w-full min-h-[44px] px-3.5 py-2.5 text-sm"
            >
              <option value="">Select your role (optional)</option>
              {ROLE_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>

          {error && (
            <p role="alert" className="text-xs text-red-400">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={loading}
            className="cs-btn-primary w-full min-h-[46px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium disabled:opacity-60 cursor-pointer"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                <span>Checking in...</span>
              </>
            ) : (
              <>
                <UserCheck className="w-4 h-4" aria-hidden="true" />
                <span>Enter Security Workbench</span>
              </>
            )}
          </button>
        </form>
      </div>
    </div>
  );
}
