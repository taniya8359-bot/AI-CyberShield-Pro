import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Bell,
  ChevronLeft,
  ChevronRight,
  FileBarChart2,
  LayoutDashboard,
  Link2,
  Mail,
  MailWarning,
  Menu,
  MessageSquareCode,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  User,
  X,
} from 'lucide-react';
import { AdminUsersPanel } from './components/AdminUsersPanel';
import { AssistantPanel } from './components/AssistantPanel';
import { OverviewPanel } from './components/OverviewPanel';
import { PhishingDetectorPanel } from './components/PhishingDetectorPanel';
import { ReportsPanel } from './components/ReportsPanel';
import { SettingsPanel } from './components/SettingsPanel';
import { UrlAnalyzerPanel } from './components/UrlAnalyzerPanel';
import { WelcomeCheckInModal } from './components/WelcomeCheckInModal';
import type {
  AnalysisMode,
  PhishingAnalysisResult,
  QuotaStats,
  ScanHistoryItem,
  UrlAnalysisResult,
  UserCheckInProfile,
} from './types/security';

type NavTab = 'overview' | 'url' | 'phishing' | 'email' | 'assistant' | 'reports' | 'settings';
type ViewRoute = NavTab | 'admin';

const HISTORY_STORAGE_KEY = 'ai_cybershield_scan_history_v1';
const USER_PROFILE_STORAGE_KEY = 'ai_cybershield_user_profile_v1';

const NAV_ITEMS: Array<{ id: NavTab; label: string; shortLabel: string; Icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', shortLabel: 'Overview', Icon: LayoutDashboard },
  { id: 'url', label: 'URL Analyzer', shortLabel: 'URLs', Icon: Link2 },
  { id: 'phishing', label: 'Phishing Detector', shortLabel: 'Phish', Icon: MailWarning },
  { id: 'email', label: 'Email Analyzer', shortLabel: 'Email', Icon: Mail },
  { id: 'assistant', label: 'AI Assistant', shortLabel: 'Assist', Icon: MessageSquareCode },
  { id: 'reports', label: 'Security Reports', shortLabel: 'Reports', Icon: FileBarChart2 },
  { id: 'settings', label: 'Settings', shortLabel: 'Settings', Icon: Settings },
];

const MOBILE_PRIMARY_TABS: NavTab[] = ['overview', 'url', 'phishing', 'assistant', 'reports'];

export default function App() {
  const [activeTab, setActiveTab] = useState<ViewRoute>(() => {
    if (
      typeof window !== 'undefined' &&
      (window.location.hash === '#admin' || new URLSearchParams(window.location.search).get('admin') === '1')
    ) {
      return 'admin';
    }
    return 'overview';
  });
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [mode, setMode] = useState<AnalysisMode>('auto');
  const [prefillUrl, setPrefillUrl] = useState<string>('');
  const [globalSearch, setGlobalSearch] = useState<string>('');
  const [quota, setQuota] = useState<QuotaStats | null>(null);
  const [totalRegisteredUsers, setTotalRegisteredUsers] = useState<number | null>(null);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);

  const [userProfile, setUserProfile] = useState<UserCheckInProfile | null>(() => {
    try {
      const saved = localStorage.getItem(USER_PROFILE_STORAGE_KEY);
      return saved ? (JSON.parse(saved) as UserCheckInProfile) : null;
    } catch {
      return null;
    }
  });

  const logoClickCountRef = useRef(0);
  const logoClickTimerRef = useRef<number | null>(null);
  const notificationsRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);

  const [history, setHistory] = useState<ScanHistoryItem[]>(() => {
    try {
      const saved = localStorage.getItem(HISTORY_STORAGE_KEY);
      return saved ? (JSON.parse(saved) as ScanHistoryItem[]) : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    document.documentElement.classList.add('dark');
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history.slice(0, 50)));
    } catch {
      // Ignore storage failures
    }
  }, [history]);

  useEffect(() => {
    function handleOutsideClick(e: MouseEvent) {
      if (notificationsRef.current && !notificationsRef.current.contains(e.target as Node)) {
        setNotificationsOpen(false);
      }
      if (profileRef.current && !profileRef.current.contains(e.target as Node)) {
        setProfileOpen(false);
      }
    }
    document.addEventListener('mousedown', handleOutsideClick);
    return () => document.removeEventListener('mousedown', handleOutsideClick);
  }, []);

  const fetchHealth = useCallback(async () => {
    try {
      const [healthRes, statsRes] = await Promise.all([
        fetch('/api/health'),
        fetch('/api/users/stats'),
      ]);
      if (healthRes.ok) {
        const data = await healthRes.json();
        setQuota(data.quota);
      }
      if (statsRes.ok) {
        const stats = await statsRes.json();
        setTotalRegisteredUsers(Number(stats.totalUsers) || 0);
      }
    } catch {
      // Keep UI responsive if health endpoint is momentarily unreachable
    }
  }, []);

  useEffect(() => {
    void fetchHealth();
  }, [fetchHealth]);

  // Keyboard shortcut Ctrl+Shift+A / Cmd+Shift+A or #admin hash opens hidden Admin Registry
  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'a') {
        e.preventDefault();
        setActiveTab((prev) => (prev === 'admin' ? 'overview' : 'admin'));
      }
    }
    function handleHashChange() {
      if (window.location.hash === '#admin') {
        setActiveTab('admin');
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    window.addEventListener('hashchange', handleHashChange);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('hashchange', handleHashChange);
    };
  }, []);

  function handleCheckInComplete(profile: UserCheckInProfile, totalUsers: number) {
    setUserProfile(profile);
    setTotalRegisteredUsers(totalUsers);
    try {
      localStorage.setItem(USER_PROFILE_STORAGE_KEY, JSON.stringify(profile));
    } catch {
      // Ignore storage failures
    }
  }

  function handleLogoTrigger() {
    setActiveTab('overview');
    setMobileMenuOpen(false);
    logoClickCountRef.current += 1;
    if (logoClickTimerRef.current) {
      window.clearTimeout(logoClickTimerRef.current);
    }
    if (logoClickCountRef.current >= 5) {
      logoClickCountRef.current = 0;
      setActiveTab('admin');
      return;
    }
    logoClickTimerRef.current = window.setTimeout(() => {
      logoClickCountRef.current = 0;
    }, 1800);
  }

  function handleUrlResult(result: UrlAnalysisResult, nextQuota: QuotaStats) {
    setQuota(nextQuota);
    const entry: ScanHistoryItem = {
      id: result.id,
      type: 'url',
      target: result.anatomy.hostname !== 'none' ? result.anatomy.hostname : result.inputUrl,
      riskScore: result.riskScore,
      severity: result.severity,
      verdict: result.verdict,
      source: result.analysisSource,
      timestamp: result.timestamp,
      summary: result.aiExplanation.summary,
    };
    setHistory((prev) => [entry, ...prev].slice(0, 50));
  }

  function handlePhishingResult(result: PhishingAnalysisResult, nextQuota: QuotaStats) {
    setQuota(nextQuota);
    const entry: ScanHistoryItem = {
      id: result.id,
      type: 'phishing',
      target: result.subjectSummary !== 'Not provided' ? result.subjectSummary : result.senderSummary,
      riskScore: result.riskScore,
      severity: result.severity,
      verdict: result.verdict,
      source: result.analysisSource,
      timestamp: result.timestamp,
      summary: result.aiExplanation.summary,
    };
    setHistory((prev) => [entry, ...prev].slice(0, 50));
  }

  function handleInspectUrlFromPhishing(url: string) {
    setPrefillUrl(url);
    setActiveTab('url');
  }

  function handleExportHistory() {
    const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), scans: history }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai-cybershield-report-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const securityAlerts = useMemo(() => {
    const list: Array<{ id: string; title: string; subtitle: string; score?: number }> = [];
    if (quota?.cooldownActive) {
      list.push({
        id: 'cooldown',
        title: `Quota cooldown active (${quota.cooldownRemainingSec}s)`,
        subtitle: 'Rule-based fallback active to conserve quota',
      });
    }
    for (const item of history.filter((h) => h.riskScore >= 50).slice(0, 5)) {
      list.push({
        id: item.id,
        title: item.verdict,
        subtitle: item.target,
        score: item.riskScore,
      });
    }
    return list;
  }, [history, quota]);

  const activeNavLabel =
    activeTab === 'admin'
      ? 'Admin Registry'
      : NAV_ITEMS.find((item) => item.id === activeTab)?.label ?? 'Overview';

  const renderSidebar = (collapsed: boolean, isMobile = false) => (
    <div className="flex flex-col h-full justify-between py-4 px-3">
      <div className="space-y-5">
        {/* Brand + Collapse Toggle */}
        <div className={`flex items-center ${collapsed ? 'justify-center' : 'justify-between px-1'}`}>
          <button
            type="button"
            onClick={handleLogoTrigger}
            aria-label="AI CyberShield Overview"
            className="flex items-center gap-2.5 text-left cursor-pointer"
          >
            <span className="flex items-center justify-center w-9 h-9 rounded-xl bg-gradient-to-br from-[#8B5CF6] to-[#A855F7] text-white shadow-[0_0_20px_-3px_rgba(139,92,246,0.7)] shrink-0">
              <Shield className="w-4 h-4" aria-hidden="true" />
            </span>
            {!collapsed && (
              <span className="text-base font-bold tracking-tight text-white whitespace-nowrap">
                CyberShield
              </span>
            )}
          </button>

          {isMobile && (
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation menu"
              className="p-2 text-[#A1A1B5] hover:text-white cursor-pointer"
            >
              <X className="w-5 h-5" />
            </button>
          )}
        </div>

        {/* Navigation Items */}
        <nav aria-label="Primary modules" className="space-y-1.5">
          {NAV_ITEMS.map(({ id, label, Icon }) => {
            const isActive = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                title={collapsed ? label : undefined}
                onClick={() => {
                  setActiveTab(id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full min-h-[44px] flex items-center ${
                  collapsed ? 'justify-center px-2' : 'gap-3 px-3'
                } py-2.5 text-sm font-medium rounded-xl transition-all whitespace-nowrap cursor-pointer ${
                  isActive
                    ? 'bg-[#8B5CF6]/18 text-white border border-[#8B5CF6]/45 shadow-[0_0_22px_-6px_rgba(139,92,246,0.6)]'
                    : 'text-[#A1A1B5] hover:bg-[#151522] hover:text-white border border-transparent'
                }`}
              >
                <span
                  className={`flex items-center justify-center w-7 h-7 rounded-lg shrink-0 transition-colors ${
                    isActive
                      ? 'bg-gradient-to-br from-[#8B5CF6] to-[#A855F7] text-white'
                      : 'text-[#A1A1B5]'
                  }`}
                >
                  <Icon className="w-4 h-4" aria-hidden="true" />
                </span>
                {!collapsed && <span>{label}</span>}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Bottom Collapse & Mode Control */}
      <div className="space-y-2.5 pt-4 border-t border-[#8B5CF6]/15">
        {!collapsed && (
          <div className="grid grid-cols-2 gap-1 p-1 bg-[#080810] border border-[#8B5CF6]/20 rounded-xl">
            <button
              type="button"
              onClick={() => setMode('auto')}
              className={`min-h-[34px] px-2 py-1 text-[11px] font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                mode === 'auto'
                  ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                  : 'text-[#A1A1B5] hover:text-white'
              }`}
            >
              AI + Rules
            </button>
            <button
              type="button"
              onClick={() => setMode('rule-only')}
              className={`min-h-[34px] px-2 py-1 text-[11px] font-medium rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                mode === 'rule-only'
                  ? 'bg-[#8B5CF6]/25 text-white border border-[#8B5CF6]/45'
                  : 'text-[#A1A1B5] hover:text-white'
              }`}
            >
              Rule-Only
            </button>
          </div>
        )}

        {!isMobile && (
          <button
            type="button"
            onClick={() => setSidebarCollapsed((prev) => !prev)}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="w-full min-h-[40px] flex items-center justify-center gap-2 px-2 py-2 text-xs font-medium text-[#A1A1B5] hover:text-white bg-[#151522] border border-[#8B5CF6]/15 hover:border-[#8B5CF6]/40 rounded-xl transition-colors cursor-pointer"
          >
            {collapsed ? (
              <ChevronRight className="w-4 h-4" aria-hidden="true" />
            ) : (
              <>
                <ChevronLeft className="w-4 h-4" aria-hidden="true" />
                <span>Collapse Rail</span>
              </>
            )}
          </button>
        )}
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-[#080810] text-[#A1A1B5] flex relative overflow-x-hidden">
      {/* Subtle Ambient Purple Glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 h-80 bg-[radial-gradient(ellipse_75%_45%_at_55%_0%,rgba(139,92,246,0.16),transparent)]"
      />

      {/* Collapsible Left Sidebar (Desktop) */}
      <aside
        className={`hidden lg:block shrink-0 bg-[#0B0B14] border-r border-[#8B5CF6]/15 sticky top-0 h-screen z-20 transition-[width] duration-200 ${
          sidebarCollapsed ? 'w-[76px]' : 'w-[228px]'
        }`}
      >
        {renderSidebar(sidebarCollapsed)}
      </aside>

      {/* Mobile Slide-Over Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/75 backdrop-blur-sm"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative w-72 max-w-[82vw] bg-[#0B0B14] border-r border-[#8B5CF6]/25 h-full z-10">
            {renderSidebar(false, true)}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col relative z-10">
        {/* Top Navigation Bar: Logo / Breadcrumb + Search + Notifications + Profile */}
        <header className="h-16 px-3.5 sm:px-6 lg:px-8 bg-[#0B0B14]/90 backdrop-blur-md border-b border-[#8B5CF6]/15 flex items-center justify-between gap-3 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden min-h-[44px] min-w-[44px] flex items-center justify-center -ml-2 text-[#A1A1B5] hover:text-white cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-2 text-sm truncate">
              <span className="lg:hidden flex items-center justify-center w-7 h-7 rounded-lg bg-gradient-to-br from-[#8B5CF6] to-[#A855F7] text-white shrink-0">
                <Shield className="w-3.5 h-3.5" aria-hidden="true" />
              </span>
              <span className="text-[#71718A] hidden sm:inline">AI CyberShield</span>
              <span className="text-[#8B5CF6]/50 hidden sm:inline" aria-hidden="true">/</span>
              <span className="font-semibold text-white truncate">{activeNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 shrink-0">
            {/* Global Search (filters Overview / jumps to Reports) */}
            <div className="relative hidden md:block w-56 lg:w-64">
              <Search className="w-3.5 h-3.5 text-[#71718A] absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                type="text"
                value={globalSearch}
                onChange={(e) => {
                  setGlobalSearch(e.target.value);
                  if (activeTab !== 'overview' && activeTab !== 'reports') {
                    setActiveTab('overview');
                  }
                }}
                placeholder="Filter scan events..."
                aria-label="Search scan events"
                className="cs-input w-full h-9 pl-8 pr-3 text-xs"
              />
            </div>

            {/* Notifications Bell Popover */}
            <div className="relative" ref={notificationsRef}>
              <button
                type="button"
                onClick={() => {
                  setNotificationsOpen((prev) => !prev);
                  setProfileOpen(false);
                }}
                aria-label="Security alerts notifications"
                className="relative min-h-[40px] min-w-[40px] flex items-center justify-center rounded-xl bg-[#151522] border border-[#8B5CF6]/20 hover:border-[#8B5CF6]/50 text-[#A1A1B5] hover:text-white transition-colors cursor-pointer"
              >
                <Bell className="w-4 h-4" />
                {securityAlerts.length > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-[#8B5CF6] text-[10px] font-mono tabular-nums font-semibold text-white flex items-center justify-center">
                    {securityAlerts.length}
                  </span>
                )}
              </button>

              {notificationsOpen && (
                <div className="absolute right-0 mt-2 w-72 sm:w-80 cs-card p-3 space-y-2.5 z-40">
                  <div className="flex items-center justify-between px-1">
                    <span className="text-xs font-semibold text-white">Security Alerts</span>
                    <span className="text-[11px] font-mono tabular-nums text-[#A1A1B5]">
                      {securityAlerts.length} active
                    </span>
                  </div>
                  {securityAlerts.length === 0 ? (
                    <p className="px-1 py-3 text-xs text-[#A1A1B5]">
                      No high-risk alerts or quota warnings in this session.
                    </p>
                  ) : (
                    <div className="space-y-1.5 max-h-60 overflow-y-auto">
                      {securityAlerts.map((alert) => (
                        <button
                          key={alert.id}
                          type="button"
                          onClick={() => {
                            setNotificationsOpen(false);
                            setActiveTab('reports');
                          }}
                          className="w-full text-left cs-panel p-2.5 hover:border-[#8B5CF6]/45 transition-colors cursor-pointer"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="flex items-center gap-1.5 text-xs font-medium text-white truncate">
                              <ShieldAlert className="w-3.5 h-3.5 text-red-400 shrink-0" aria-hidden="true" />
                              <span className="truncate">{alert.title}</span>
                            </span>
                            {alert.score !== undefined && (
                              <span className="text-[11px] font-mono tabular-nums text-[#A855F7] shrink-0">
                                {alert.score}
                              </span>
                            )}
                          </div>
                          <p className="text-[11px] font-mono text-[#A1A1B5] truncate mt-0.5 pl-5">
                            {alert.subtitle}
                          </p>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Profile Popover */}
            <div className="relative" ref={profileRef}>
              <button
                type="button"
                onClick={() => {
                  setProfileOpen((prev) => !prev);
                  setNotificationsOpen(false);
                }}
                aria-label="Analyst profile and quick settings"
                className="min-h-[40px] flex items-center gap-2 px-2.5 py-1.5 rounded-xl bg-[#151522] border border-[#8B5CF6]/20 hover:border-[#8B5CF6]/50 text-xs text-white transition-colors cursor-pointer"
              >
                <span className="flex items-center justify-center w-6 h-6 rounded-lg bg-[#8B5CF6]/25 text-[#A855F7]">
                  <User className="w-3.5 h-3.5" aria-hidden="true" />
                </span>
                <span className="hidden sm:inline font-medium max-w-[120px] truncate">
                  {userProfile?.name ?? 'Analyst'}
                </span>
              </button>

              {profileOpen && (
                <div className="absolute right-0 mt-2 w-60 cs-card p-3 space-y-2 z-40">
                  <div className="px-2 py-1 border-b border-[#8B5CF6]/15">
                    <div className="text-xs font-semibold text-white truncate">
                      {userProfile?.name ?? 'Security Analyst'}
                    </div>
                    <div className="text-[11px] text-[#A1A1B5] truncate">
                      {userProfile?.role || `Mode: ${mode === 'auto' ? 'AI + Rules' : 'Rule-Only'}`}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveTab('reports');
                      setProfileOpen(false);
                    }}
                    className="w-full text-left px-2.5 py-2 text-xs text-[#A1A1B5] hover:text-white hover:bg-[#151522] rounded-lg transition-colors cursor-pointer"
                  >
                    Security Reports
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveTab('settings');
                      setProfileOpen(false);
                    }}
                    className="w-full text-left px-2.5 py-2 text-xs text-[#A1A1B5] hover:text-white hover:bg-[#151522] rounded-lg transition-colors cursor-pointer"
                  >
                    Settings & Cloud Blueprints
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveTab('admin');
                      setProfileOpen(false);
                    }}
                    className="w-full text-left px-2.5 py-2 text-xs text-[#71718A] hover:text-[#A855F7] hover:bg-[#151522] rounded-lg transition-colors border-t border-[#8B5CF6]/10 pt-2 cursor-pointer"
                  >
                    Owner Admin Registry
                  </button>
                </div>
              )}
            </div>

            {/* Primary CTA */}
            <button
              type="button"
              onClick={() => setActiveTab(activeTab === 'url' ? 'phishing' : 'url')}
              className="cs-btn-primary min-h-[38px] px-3.5 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
            >
              {activeTab === 'url' ? 'Check Email' : 'Scan URL'}
            </button>
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 w-full max-w-[1260px] mx-auto px-3.5 sm:px-6 lg:px-8 pt-5 sm:pt-7 pb-24 lg:pb-10">
          {activeTab === 'overview' && (
            <OverviewPanel
              history={history}
              quota={quota}
              totalRegisteredUsers={totalRegisteredUsers}
              userName={userProfile?.name ?? null}
              searchFilter={globalSearch}
              onNavigate={(tab) => setActiveTab(tab)}
              onClearHistory={() => setHistory([])}
              onExportHistory={handleExportHistory}
            />
          )}

          {activeTab === 'url' && (
            <UrlAnalyzerPanel
              mode={mode}
              prefillUrl={prefillUrl}
              onResult={handleUrlResult}
            />
          )}

          {(activeTab === 'phishing' || activeTab === 'email') && (
            <PhishingDetectorPanel
              mode={mode}
              defaultFocus={activeTab === 'email' ? 'email' : 'phishing'}
              onResult={handlePhishingResult}
              onInspectUrl={handleInspectUrlFromPhishing}
            />
          )}

          {activeTab === 'assistant' && (
            <AssistantPanel mode={mode} onQuotaUpdate={setQuota} />
          )}

          {activeTab === 'reports' && (
            <ReportsPanel
              history={history}
              onExportJson={handleExportHistory}
              onClearHistory={() => setHistory([])}
              onNavigate={(tab) => setActiveTab(tab)}
            />
          )}

          {activeTab === 'settings' && (
            <SettingsPanel
              mode={mode}
              quota={quota}
              onChangeMode={setMode}
              onQuotaRefresh={setQuota}
              onClearHistory={() => setHistory([])}
            />
          )}

          {activeTab === 'admin' && (
            <AdminUsersPanel
              onTotalUsersChange={setTotalRegisteredUsers}
              onClose={() => setActiveTab('overview')}
            />
          )}
        </main>

        {/* First-Run User Check-In Modal (shown when no profile saved in localStorage) */}
        {!userProfile && activeTab !== 'admin' && (
          <WelcomeCheckInModal onComplete={handleCheckInComplete} />
        )}

        {/* Mobile Bottom Navigation */}
        <nav
          aria-label="Mobile quick navigation"
          className="lg:hidden fixed bottom-0 inset-x-0 z-30 bg-[#0B0B14]/95 backdrop-blur-md border-t border-[#8B5CF6]/20 px-1 py-1 grid grid-cols-5"
        >
          {NAV_ITEMS.filter((item) => MOBILE_PRIMARY_TABS.includes(item.id)).map(({ id, shortLabel, Icon }) => {
            const isActive = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setActiveTab(id)}
                className={`min-h-[48px] flex flex-col items-center justify-center gap-0.5 rounded-xl text-[11px] font-medium transition-colors cursor-pointer ${
                  isActive
                    ? 'text-white bg-[#8B5CF6]/20 border border-[#8B5CF6]/35'
                    : 'text-[#A1A1B5]'
                }`}
              >
                <Icon className="w-4 h-4" aria-hidden="true" />
                <span>{shortLabel}</span>
              </button>
            );
          })}
        </nav>
      </div>
    </div>
  );
}
