/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  Network,
  Cpu,
  Crosshair,
  AlertTriangle,
  ShieldCheck,
  ShieldAlert,
  Sliders,
  FileText,
  Info,
  Pause,
  Play,
  Menu,
  X,
  Home,
  LogOut,
  BookOpen,
} from 'lucide-react';
import {
  AttackMode,
  MitigationActionType,
  SimulationSnapshot,
  TabId,
  ToastNotification,
} from './types/sdn';
import {
  advanceSimulationTick,
  applyMitigationDecision,
  approveAllPendingMitigations,
  createInitialSnapshot,
  formatTimeLabel,
  releaseBlockedHost,
  resetSimulation,
  startAttackScenario,
} from './services/mockSdnService';
import { OverviewTab } from './components/OverviewTab';
import { TopologyTab } from './components/TopologyTab';
import { GnnDetectionTab } from './components/GnnDetectionTab';
import { LocalizationTab } from './components/LocalizationTab';
import { ExplainableAlertsTab } from './components/ExplainableAlertsTab';
import { RobustnessTrustTab } from './components/RobustnessTrustTab';
import { MitigationCenterTab } from './components/MitigationCenterTab';
import { ReportsTab } from './components/ReportsTab';
import { AboutArchitectureTab } from './components/AboutArchitectureTab';
import { ToastContainer } from './components/ToastContainer';
import { HomeLandingPage } from './components/HomeLandingPage';
import { OperatorGuideDrawer } from './components/OperatorGuideDrawer';
import { AuthSession, authService } from './services/authService';

interface NavItem {
  id: TabId;
  label: string;
  icon: React.FC<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'topology', label: 'Network Topology', icon: Network },
  { id: 'gnn', label: 'GNN Detection', icon: Cpu },
  { id: 'localization', label: 'Source Localization', icon: Crosshair },
  { id: 'alerts', label: 'Explainable Alerts', icon: AlertTriangle },
  { id: 'robustness', label: 'Robustness & Trust', icon: ShieldCheck },
  { id: 'mitigation', label: 'Mitigation Center', icon: Sliders },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'about', label: 'About / Architecture', icon: Info },
];

export default function App() {
  const [view, setView] = useState<'home' | 'dashboard'>('home');
  const [session, setSession] = useState<AuthSession | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [snapshot, setSnapshot] = useState<SimulationSnapshot>(() =>
    createInitialSnapshot()
  );
  const [isPaused, setIsPaused] = useState(false);
  const [currentTime, setCurrentTime] = useState<string>(() => formatTimeLabel());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastNotification[]>([]);
  const [isBooting, setIsBooting] = useState(true);
  const [simError, setSimError] = useState<string | null>(null);

  const prevLifecycleRef = useRef(snapshot.lifecycleState);
  const snapshotRef = useRef(snapshot);
  snapshotRef.current = snapshot;
  const toastTimersRef = useRef<Map<string, number>>(new Map());

  const pushToast = useCallback(
    (
      title: string,
      message: string,
      variant: 'safe' | 'danger' | 'neutral' = 'neutral'
    ) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      const toast: ToastNotification = {
        id,
        title,
        message,
        variant,
        timestamp: formatTimeLabel(),
      };
      setToasts((prev) => [toast, ...prev].slice(0, 3));
      const timerId = window.setTimeout(() => {
        toastTimersRef.current.delete(id);
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 5200);
      toastTimersRef.current.set(id, timerId);
    },
    []
  );

  const dismissToast = useCallback((id: string) => {
    const timerId = toastTimersRef.current.get(id);
    if (timerId !== undefined) {
      window.clearTimeout(timerId);
      toastTimersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      timers.forEach((timerId) => window.clearTimeout(timerId));
      timers.clear();
    };
  }, []);

  // Close mobile drawer on Escape key
  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  // Brief realistic loading skeleton on initial mount
  useEffect(() => {
    const timer = window.setTimeout(() => setIsBooting(false), 320);
    return () => window.clearTimeout(timer);
  }, []);

  // Live 1-second clock
  useEffect(() => {
    const clock = window.setInterval(() => {
      setCurrentTime(formatTimeLabel());
    }, 1000);
    return () => window.clearInterval(clock);
  }, []);

  // Live 1.5-second traffic simulator (active when viewing authenticated dashboard)
  useEffect(() => {
    if (isPaused || view !== 'dashboard' || !session) return;
    const interval = window.setInterval(() => {
      try {
        setSnapshot((prev) => advanceSimulationTick(prev));
      } catch {
        setSimError('Telemetry simulator encountered a tick error. Click Reset to recover.');
      }
    }, 1500);
    return () => window.clearInterval(interval);
  }, [isPaused, view, session]);

  // Verify active JWT Bearer token with Express server when entering dashboard
  useEffect(() => {
    if (view !== 'dashboard') return;
    if (!session) {
      setView('home');
      return;
    }
    let active = true;
    authService.verifyMe(session.token).catch(() => {
      if (!active) return;
      setSession(null);
      setView('home');
      pushToast(
        'Session Expired',
        'Your JWT session expired or was revoked. Sign in again to access the console.',
        'danger'
      );
    });
    return () => {
      active = false;
    };
  }, [view, session, pushToast]);

  // Notify when closed-loop mitigation reaches Verified state
  useEffect(() => {
    if (
      prevLifecycleRef.current === 'Mitigating' &&
      snapshot.lifecycleState === 'Verified'
    ) {
      pushToast(
        'Mitigation Verified',
        'Closed-loop check confirmed: target host traffic returned to nominal baseline.',
        'safe'
      );
    }
    prevLifecycleRef.current = snapshot.lifecycleState;
  }, [snapshot.lifecycleState, pushToast]);

  const handleLaunchAttack = useCallback(
    (mode: AttackMode) => {
      setSimError(null);
      if (mode === 'normal') {
        setSnapshot((prev) => resetSimulation(prev));
        pushToast(
          'Normal Traffic Resumed',
          'Simulated SDN topology restored to clean baseline traffic.',
          'safe'
        );
        return;
      }

      const { snapshot: next, newAlert } = startAttackScenario(
        snapshotRef.current,
        mode
      );
      setSnapshot(next);
      if (newAlert) {
        pushToast(
          `${newAlert.severity} Alert: ${newAlert.attackType}`,
          `Detected ${newAlert.sourceIp} targeting ${newAlert.targetIp}. Review in Mitigation Center.`,
          'danger'
        );
      }
    },
    [pushToast]
  );

  const handleReset = useCallback(() => {
    setSimError(null);
    setSnapshot((prev) => resetSimulation(prev));
    pushToast(
      'Simulation Reset',
      'Cleared active attack states, alerts, and OpenFlow drop rules.',
      'neutral'
    );
  }, [pushToast]);

  const handleDecideMitigation = useCallback(
    (
      id: string,
      decision: 'approve' | 'reject',
      chosenAction?: MitigationActionType
    ) => {
      setSnapshot((prev) =>
        applyMitigationDecision(prev, id, decision, chosenAction)
      );
      if (decision === 'approve') {
        pushToast(
          'Ryu Flow Rule Pushed',
          `Admin approved "${chosenAction ?? 'Mitigation'}". Verifying target traffic drop...`,
          'safe'
        );
      } else {
        pushToast(
          'Mitigation Proposal Rejected',
          'Alert marked dismissed; flow table unchanged.',
          'neutral'
        );
      }
    },
    [pushToast]
  );

  const handleApproveAll = useCallback(
    (actionOverrides?: Record<string, MitigationActionType>) => {
      const pendingCount = snapshotRef.current.mitigations.filter(
        (m) => m.status === 'Pending'
      ).length;
      if (pendingCount === 0) return;
      setSnapshot((prev) => approveAllPendingMitigations(prev, actionOverrides));
      pushToast(
        'All Pending Mitigations Approved',
        'Simulated Ryu OpenFlow rules deployed. Running closed-loop verification...',
        'safe'
      );
    },
    [pushToast]
  );

  const handleReleaseBlock = useCallback(
    (hostId: string) => {
      setSnapshot((prev) => releaseBlockedHost(prev, hostId));
      pushToast(
        'Host Block Released',
        `Removed priority drop rule for ${hostId} via simulated Ryu /stats/flowentry/delete.`,
        'neutral'
      );
    },
    [pushToast]
  );

  const isUnderAttack =
    snapshot.riskScore >= 50 ||
    snapshot.lifecycleState === 'Attack Detected' ||
    snapshot.lifecycleState === 'Awaiting Approval';

  const pendingMitigationsCount = snapshot.mitigations.filter(
    (m) => m.status === 'Pending'
  ).length;
  const activeAlertsCount = snapshot.alerts.filter(
    (a) => a.status === 'Pending Approval' || a.status === 'Active'
  ).length;

  const handleAuthenticated = useCallback(
    (newSession: AuthSession) => {
      setSession(newSession);
      setView('dashboard');
      pushToast(
        'JWT Session Verified',
        `Signed in as ${newSession.user.username} (${newSession.user.role}).`,
        'safe'
      );
    },
    [pushToast]
  );

  const handleSignOut = useCallback(async () => {
    if (session?.token) {
      await authService.logout(session.token);
    }
    setSession(null);
    setView('home');
    setMobileMenuOpen(false);
    pushToast(
      'Signed Out',
      'JWT session revoked on server and cleared from memory.',
      'neutral'
    );
  }, [session, pushToast]);

  const activeNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];

  if (view === 'home' || !session) {
    return (
      <>
        <HomeLandingPage
          session={session}
          onAuthenticated={handleAuthenticated}
          onEnterDashboard={() => setView('dashboard')}
        />
        <ToastContainer toasts={toasts} onDismiss={dismissToast} />
      </>
    );
  }

  return (
    <div className="min-h-screen bg-black text-white flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-[#1F1F1F] bg-[#060606] no-print">
        <div className="flex h-16 items-center justify-between border-b border-[#1F1F1F] px-5">
          <button
            type="button"
            onClick={() => setActiveTab('overview')}
            className="flex items-center gap-2.5 text-left focus-visible:outline-none"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-xl border border-[#3BB78F] bg-[#145943]/20 text-[#3BB78F]">
              <ShieldCheck className="h-4 w-4" />
            </span>
            <span className="text-base font-bold tracking-tight text-white whitespace-nowrap">
              TopoGuard-SDN
            </span>
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1" aria-label="Dashboard sections">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            const badgeCount =
              item.id === 'mitigation'
                ? pendingMitigationsCount
                : item.id === 'alerts'
                ? activeAlertsCount
                : 0;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex w-full items-center justify-between rounded-xl px-3.5 py-2.5 text-sm font-medium transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F] ${
                  isActive
                    ? 'border border-[#145943] bg-[#145943]/15 text-white glow-green'
                    : 'border border-transparent text-[#B5B5B5] hover:bg-[#111111] hover:text-white'
                }`}
              >
                <span className="flex items-center gap-3 min-w-0">
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isActive ? 'text-[#3BB78F]' : 'text-[#777777]'
                    }`}
                  />
                  <span className="truncate">{item.label}</span>
                </span>

                {badgeCount > 0 && (
                  <span className="font-mono text-xs font-bold tabular-nums text-[#D93852]">
                    {badgeCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[#1F1F1F] p-4 text-xs text-[#B5B5B5] space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0">
              <p className="font-semibold text-white truncate">
                {session.user.username}
              </p>
              <p className="text-[11px] text-[#3BB78F] truncate">
                JWT Verified · Simulation Mode
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setView('home')}
              className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-xl border border-[#242424] bg-[#111111] px-2.5 py-2 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F] whitespace-nowrap"
            >
              <Home className="h-3.5 w-3.5 text-[#3BB78F]" />
              Home
            </button>
            <button
              type="button"
              onClick={handleSignOut}
              className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-xl border border-[#451822] bg-[#180A0D] px-2.5 py-2 text-xs font-semibold text-[#D93852] transition-colors hover:border-[#D93852] whitespace-nowrap"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      <AnimatePresence>
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-50 lg:hidden no-print">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setMobileMenuOpen(false)}
              className="fixed inset-0 bg-black/80"
            />
            <motion.aside
              initial={{ x: -260 }}
              animate={{ x: 0 }}
              exit={{ x: -260 }}
              transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
              className="fixed inset-y-0 left-0 z-50 flex w-64 flex-col border-r border-[#1F1F1F] bg-[#060606]"
            >
              <div className="flex h-16 items-center justify-between border-b border-[#1F1F1F] px-5">
                <span className="text-base font-bold text-white">TopoGuard-SDN</span>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close menu"
                  className="rounded-lg p-1.5 text-[#B5B5B5] hover:text-white"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>
              <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeTab === item.id;
                  const badgeCount =
                    item.id === 'mitigation'
                      ? pendingMitigationsCount
                      : item.id === 'alerts'
                      ? activeAlertsCount
                      : 0;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setActiveTab(item.id);
                        setMobileMenuOpen(false);
                      }}
                      className={`flex w-full items-center justify-between rounded-xl px-3.5 py-2.5 text-sm font-medium ${
                        isActive
                          ? 'border border-[#145943] bg-[#145943]/15 text-white'
                          : 'text-[#B5B5B5] hover:bg-[#111111] hover:text-white'
                      }`}
                    >
                      <span className="flex items-center gap-3 min-w-0">
                        <Icon
                          className={`h-4 w-4 shrink-0 ${
                            isActive ? 'text-[#3BB78F]' : 'text-[#777777]'
                          }`}
                        />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {badgeCount > 0 && (
                        <span className="font-mono text-xs font-bold tabular-nums text-[#D93852]">
                          {badgeCount}
                        </span>
                      )}
                    </button>
                  );
                })}
              </nav>
              <div className="border-t border-[#1F1F1F] p-4 flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setView('home');
                    setMobileMenuOpen(false);
                  }}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-xl border border-[#242424] bg-[#111111] px-3 py-2 text-xs font-semibold text-white"
                >
                  <Home className="h-3.5 w-3.5 text-[#3BB78F]" />
                  Home
                </button>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-xl border border-[#451822] bg-[#180A0D] px-3 py-2 text-xs font-semibold text-[#D93852]"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Sign Out
                </button>
              </div>
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      {/* Main Content Shell */}
      <div className="flex flex-1 flex-col lg:pl-64 min-w-0">
        {/* Top Header */}
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-4 border-b border-[#1F1F1F] bg-black/95 px-4 sm:px-6 backdrop-blur-sm no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="inline-flex h-9 w-9 items-center justify-center rounded-xl border border-[#242424] bg-[#0A0A0A] text-[#B5B5B5] hover:text-white lg:hidden shrink-0"
            >
              <Menu className="h-4 w-4" />
            </button>

            <div className="flex items-center gap-3 min-w-0">
              <h1 className="text-sm sm:text-base font-semibold text-white truncate">
                {activeNav.label}
              </h1>
              <span
                className="inline-flex items-center rounded-lg border border-[#2C2C2C] bg-[#111111] px-2.5 py-1 text-[11px] font-semibold text-[#B5B5B5] whitespace-nowrap shrink-0"
                title="All network traffic, GNN detections, and Ryu rules are simulated"
              >
                Simulation Mode
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <span className="hidden md:inline-block font-mono text-xs tabular-nums text-[#B5B5B5]">
              {currentTime}
            </span>

            {/* Network Status Indicator (Explicit icon + text, never hue alone) */}
            <div
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold whitespace-nowrap shrink-0 ${
                isUnderAttack
                  ? 'border-[#D93852] bg-[#8F162B]/25 text-[#D93852] glow-red'
                  : 'border-[#145943] bg-[#145943]/20 text-[#3BB78F]'
              }`}
            >
              {isUnderAttack ? (
                <ShieldAlert className="h-3.5 w-3.5" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5" />
              )}
              <span>{isUnderAttack ? 'Under Attack' : 'Secure'}</span>
            </div>

            {/* Context-Aware Quick Guide Button */}
            <button
              type="button"
              onClick={() => setGuideOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#242424] bg-[#111111] px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F] whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F]"
              aria-label="Open operator quick guide"
            >
              <BookOpen className="h-3.5 w-3.5 text-[#3BB78F]" />
              <span className="hidden sm:inline">Guide</span>
            </button>

            {/* Pause / Resume Live Updates */}
            <button
              type="button"
              onClick={() => setIsPaused((p) => !p)}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F] ${
                isPaused
                  ? 'border-[#D93852] bg-[#180A0D] text-white'
                  : 'border-[#242424] bg-[#111111] text-white hover:border-[#3BB78F]'
              }`}
              aria-label={isPaused ? 'Resume live updates' : 'Pause live updates'}
            >
              {isPaused ? (
                <>
                  <Play className="h-3.5 w-3.5 text-[#3BB78F]" />
                  <span className="hidden sm:inline">Resume</span>
                </>
              ) : (
                <>
                  <Pause className="h-3.5 w-3.5 text-[#B5B5B5]" />
                  <span className="hidden sm:inline">Pause</span>
                </>
              )}
            </button>
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">
          {simError && (
            <div className="mb-6 flex items-center justify-between gap-4 rounded-2xl border border-[#D93852] bg-[#180A0D] p-4 text-xs text-white">
              <span>{simError}</span>
              <button
                type="button"
                onClick={handleReset}
                className="rounded-lg border border-[#D93852] bg-[#8F162B] px-3 py-1.5 font-semibold text-white whitespace-nowrap shrink-0"
              >
                Recover Simulator
              </button>
            </div>
          )}

          {isBooting ? (
            <div className="space-y-6 animate-pulse">
              <div className="h-24 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A]" />
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
                {Array.from({ length: 6 }).map((_, i) => (
                  <div
                    key={i}
                    className="h-28 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A]"
                  />
                ))}
              </div>
              <div className="h-80 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A]" />
            </div>
          ) : (
            <motion.div
              key={activeTab}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
            >
              {activeTab === 'overview' && (
                <OverviewTab
                  snapshot={snapshot}
                  onLaunchAttack={handleLaunchAttack}
                  onReset={handleReset}
                  onNavigate={setActiveTab}
                />
              )}

              {activeTab === 'topology' && (
                <TopologyTab
                  snapshot={snapshot}
                  onLaunchAttack={handleLaunchAttack}
                  onReset={handleReset}
                  onNavigate={setActiveTab}
                />
              )}

              {activeTab === 'gnn' && <GnnDetectionTab snapshot={snapshot} />}

              {activeTab === 'localization' && (
                <LocalizationTab
                  snapshot={snapshot}
                  onLaunchAttack={handleLaunchAttack}
                  onNavigate={setActiveTab}
                />
              )}

              {activeTab === 'alerts' && (
                <ExplainableAlertsTab
                  snapshot={snapshot}
                  onLaunchAttack={handleLaunchAttack}
                  onNavigate={setActiveTab}
                />
              )}

              {activeTab === 'robustness' && (
                <RobustnessTrustTab
                  snapshot={snapshot}
                  onLaunchAttack={handleLaunchAttack}
                  onNotify={pushToast}
                />
              )}

              {activeTab === 'mitigation' && (
                <MitigationCenterTab
                  snapshot={snapshot}
                  onDecideMitigation={handleDecideMitigation}
                  onApproveAll={handleApproveAll}
                  onReleaseBlock={handleReleaseBlock}
                  onLaunchAttack={handleLaunchAttack}
                />
              )}

              {activeTab === 'reports' && (
                <ReportsTab snapshot={snapshot} onNotify={pushToast} />
              )}

              {activeTab === 'about' && <AboutArchitectureTab />}
            </motion.div>
          )}
        </main>
      </div>

      {/* Context-Aware Operator Quick Guide Drawer */}
      <OperatorGuideDrawer
        isOpen={guideOpen}
        onClose={() => setGuideOpen(false)}
        activeTab={activeTab}
        snapshot={snapshot}
        onNavigate={setActiveTab}
      />

      {/* Audio-Free Subtle SOC Toasts */}
      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
