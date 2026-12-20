import React, { useEffect, useRef, useState } from 'react';
import {
  AnimatePresence,
  motion,
  useMotionValue,
  useSpring,
  useTransform,
} from 'framer-motion';
import {
  ArrowRight,
  BookOpen,
  CheckCircle2,
  ChevronRight,
  Compass,
  Eye,
  EyeOff,
  KeyRound,
  Layers,
  Lock,
  Pause,
  Play,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import {
  AuthSession,
  AuthStatusResponse,
  authService,
} from '../services/authService';

interface HomeLandingPageProps {
  session: AuthSession | null;
  onAuthenticated: (session: AuthSession) => void;
  onEnterDashboard: () => void;
}

interface VisualChapter {
  id: string;
  index: string;
  title: string;
  subtitle: string;
  whatHappens: string;
  whyItMatters: string;
  image: string;
  metricLabel: string;
  metricValue: string;
  accent: 'green' | 'red';
}

interface GuideStep {
  id: string;
  step: string;
  title: string;
  shortLabel: string;
  goal: string;
  instructions: string[];
  screenCue: string;
  tip: string;
  accent: 'green' | 'red';
}

const HERO_3D_HOTSPOTS = [
  {
    id: 'controller',
    label: 'Ryu Controller c0',
    detail: 'Polls OpenFlow 1.3 flow stats every 3 seconds and enforces approved rules.',
    x: '50%',
    y: '46%',
    tone: 'green' as const,
  },
  {
    id: 'threat',
    label: 'Isolated Threat Stream',
    detail: 'DDoS source pinpointed by GATv2 and contained by a timed drop rule.',
    x: '82%',
    y: '41%',
    tone: 'red' as const,
  },
  {
    id: 'edge',
    label: 'Verified Switch Segment',
    detail: 'IP–MAC–port verified hosts streaming healthy baseline traffic.',
    x: '24%',
    y: '62%',
    tone: 'green' as const,
  },
];

const HERO_REALWORLD_HOTSPOTS = [
  {
    id: 'topology-wall',
    label: 'Live Topology Display',
    detail: 'Analysts monitor host-to-switch traffic paths in real time without CLI guesswork.',
    x: '45%',
    y: '48%',
    tone: 'green' as const,
  },
  {
    id: 'spike-curve',
    label: 'Volumetric Spike Telemetry',
    detail: 'Packet-rate surges immediately raise the risk score and trigger explainable alerts.',
    x: '56%',
    y: '55%',
    tone: 'red' as const,
  },
  {
    id: 'analyst-desk',
    label: 'Human-in-the-Loop Desk',
    detail: 'Operators review plain-English explanations before approving OpenFlow mitigation.',
    x: '80%',
    y: '49%',
    tone: 'green' as const,
  },
];

const VISUAL_CHAPTERS: VisualChapter[] = [
  {
    id: 'topology',
    index: '01',
    title: 'Continuous SDN Telemetry',
    subtitle: 'OpenFlow 1.3 Switches + Ryu Controller',
    whatHappens:
      'Every 3 seconds, the centralized Ryu controller collects packet counts, byte volume, and duration metrics from every switch port.',
    whyItMatters:
      'You get a single live picture of the entire network instead of piecing together disconnected router logs.',
    image: '/src/assets/images/hero_sdn_3d_network_1797618545368.jpg',
    metricLabel: 'Telemetry Cadence',
    metricValue: '3.0 s Poll Interval',
    accent: 'green',
  },
  {
    id: 'gnn',
    index: '02',
    title: 'Topology-Aware Attack Detection',
    subtitle: 'GATv2 Graph Neural Network',
    whatHappens:
      'Active flows and switch links become a dynamic graph. Graph attention inspects both traffic spikes and structural paths to flag anomalies.',
    whyItMatters:
      'Catches fast DDoS floods as well as stealthy low-and-slow probes, then ranks the exact Top-1 and Top-3 suspicious source hosts.',
    image: '/src/assets/images/gnn_graph_3d_engine_1797618544934.jpg',
    metricLabel: 'Attribution Output',
    metricValue: 'Top-1 / Top-3 Sources',
    accent: 'red',
  },
  {
    id: 'trust',
    index: '03',
    title: 'Identity & Spoofing Verification',
    subtitle: 'IP–MAC–Port Hardware Binding',
    whatHappens:
      'Every host is checked against its expected IP address, MAC hardware address, and physical switch port before model aggregation.',
    whyItMatters:
      'Prevents attackers from hiding behind forged IP addresses and keeps false alarms low during spoofing attempts.',
    image: '/src/assets/images/trust_verification_3d_1797618544773.jpg',
    metricLabel: 'Identity Guard',
    metricValue: 'Real-Time Trust Score',
    accent: 'green',
  },
  {
    id: 'mitigation',
    index: '04',
    title: 'Approval-Gated OpenFlow Defense',
    subtitle: 'Closed-Loop Recovery Verification',
    whatHappens:
      'TopoGuard recommends Monitor, Rate-Limit, or Block based on risk severity. Once you approve, Ryu installs a timed rule and verifies recovery.',
    whyItMatters:
      'Critical hosts stay protected by whitelists and timed auto-expiry—never blind, irreversible automation.',
    image: '/src/assets/images/mitigation_shield_3d_1797618544977.jpg',
    metricLabel: 'Safety Controls',
    metricValue: 'Whitelist + Auto-Expiry',
    accent: 'green',
  },
];

const QUICK_START_GUIDE: GuideStep[] = [
  {
    id: 'signin',
    step: '01',
    shortLabel: 'Sign In',
    title: 'Sign In with Operator JWT Credentials',
    goal: 'Unlock the protected SOC console and mitigation controls.',
    instructions: [
      'Scroll to the Operator Access form below (or click Sign In at the top right).',
      'On first launch, choose any operator username and password (at least 6 characters) to initialize your session.',
      'Your browser receives a server-verified HS256 JWT kept strictly in memory.',
    ],
    screenCue: 'You will land directly on the Overview tab with a green "Secure" network badge.',
    tip: 'Everything inside the console runs in safe Simulation Mode—you can test any attack or block rule freely.',
    accent: 'green',
  },
  {
    id: 'baseline',
    step: '02',
    shortLabel: 'Read Baseline',
    title: 'Observe Healthy Network Traffic First',
    goal: 'Learn what normal SDN behavior looks like before launching an incident.',
    instructions: [
      'Check the 6 live KPI cards on Overview: Active Flows, Packets/sec, Risk Score, and Blocked Hosts.',
      'Open Network Topology in the left sidebar and click any green host circle or switch square.',
      'Inspect its IP, MAC address, switch port, and Trust Score in the side inspector panel.',
    ],
    screenCue: 'Healthy nodes, links, and gauges glow metallic green with Risk Score below 25.',
    tip: 'Click Pause in the top bar anytime you want to freeze live telemetry while examining a flow.',
    accent: 'green',
  },
  {
    id: 'simulate',
    step: '03',
    shortLabel: 'Run Drill',
    title: 'Launch a Safe Attack Simulation',
    goal: 'See how TopoGuard-SDN responds to different real-world threats.',
    instructions: [
      'Use the scenario controls on Overview or Network Topology to choose DDoS, Low-and-Slow, or Spoofing.',
      'Watch the topology links thicken and shift to metallic red along the exact ingress path toward the target host.',
      'Notice the live packet chart spike and the top status indicator switch to "Under Attack".',
    ],
    screenCue: 'Suspicious source hosts pulse metallic red while unaffected hosts stay metallic green.',
    tip: 'Try Low-and-Slow after DDoS to see how graph topology catches stealth attacks that stay below simple rate thresholds.',
    accent: 'red',
  },
  {
    id: 'explain',
    step: '04',
    shortLabel: 'Inspect Why',
    title: 'Pinpoint the Source & Read Plain-English Evidence',
    goal: 'Understand why the GNN raised an alert before touching switch tables.',
    instructions: [
      'Open Source Localization to see the ranked Top-1 and Top-3 suspicious hosts and highlighted attack path.',
      'Open Explainable Alerts to read the plain-English incident summary and feature importance bars.',
      'Check Robustness & Trust if you launched Spoofing to see IP–MAC–port binding mismatches.',
    ],
    screenCue: 'Every alert pairs human language with exact metrics (packet burst, SYN ratio, trust drop).',
    tip: 'Click the Quick Guide button in the dashboard top bar anytime for context-aware tips on your current tab.',
    accent: 'red',
  },
  {
    id: 'mitigate',
    step: '05',
    shortLabel: 'Approve & Verify',
    title: 'Approve Mitigation & Confirm Closed-Loop Recovery',
    goal: 'Contain the threat safely and generate an audit report.',
    instructions: [
      'Open Mitigation Center and review the pending OpenFlow recommendation (Rate-Limit or Block).',
      'Click Approve to deploy the simulated Ryu rule—protected targets cannot be accidentally blocked.',
      'Watch the lifecycle progress from Mitigating to Verified as target traffic drops back to green baseline, then export a PDF or JSON report.',
    ],
    screenCue: 'Once verified, the risk gauge drops back to metallic green and the incident is logged.',
    tip: 'You can release any blocked host immediately with one click or hit Reset to start a fresh drill.',
    accent: 'green',
  },
];

const ResilientMedia: React.FC<{
  src: string;
  alt: string;
  className?: string;
}> = ({ src, alt, className = '' }) => {
  const [failed, setFailed] = useState(false);

  if (failed) {
    return (
      <div
        className={`flex flex-col items-center justify-center bg-gradient-to-br from-[#091B14] via-[#0A0A0A] to-[#1A0A0E] p-6 text-center ${className}`}
      >
        <Layers className="h-9 w-9 text-[#3BB78F]" />
        <p className="mt-3 text-xs font-medium text-[#B5B5B5]">{alt}</p>
      </div>
    );
  }

  return (
    <img
      src={src}
      alt={alt}
      referrerPolicy="no-referrer"
      onError={() => setFailed(true)}
      className={className}
    />
  );
};

export const HomeLandingPage: React.FC<HomeLandingPageProps> = ({
  session,
  onAuthenticated,
  onEnterDashboard,
}) => {
  const authSectionRef = useRef<HTMLElement | null>(null);

  // Interactive 3D tilt for Hero visual stage
  const mouseX = useMotionValue(0);
  const mouseY = useMotionValue(0);
  const rotateX = useSpring(useTransform(mouseY, [-0.5, 0.5], [6, -6]), {
    stiffness: 180,
    damping: 22,
  });
  const rotateY = useSpring(useTransform(mouseX, [-0.5, 0.5], [-7, 7]), {
    stiffness: 180,
    damping: 22,
  });

  const [heroStageMode, setHeroStageMode] = useState<'3d' | 'realworld'>('realworld');
  const [activeHotspot, setActiveHotspot] = useState<string>('topology-wall');

  // Auto-playing visual walkthrough state
  const [chapterIdx, setChapterIdx] = useState(0);
  const [isPlaying, setIsPlaying] = useState(true);
  const [progress, setProgress] = useState(0);

  // Interactive 5-Step Quick-Start Guide state
  const [guideStepIdx, setGuideStepIdx] = useState(0);

  // Server-verified JWT Auth form state
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let active = true;
    authService
      .getStatus()
      .then((st) => {
        if (!active) return;
        setAuthStatus(st);
        if (st.usernameHint) setUsername(st.usernameHint);
      })
      .catch(() => {
        if (!active) return;
        setAuthError('Unable to reach authentication server. Restart the dev server and retry.');
      })
      .finally(() => {
        if (active) setStatusLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!isPlaying) return;
    const tick = window.setInterval(() => {
      setProgress((prev) => {
        if (prev >= 100) {
          setChapterIdx((c) => (c + 1) % VISUAL_CHAPTERS.length);
          return 0;
        }
        return prev + 2;
      });
    }, 120);
    return () => window.clearInterval(tick);
  }, [isPlaying]);

  const handleStageModeSwitch = (mode: '3d' | 'realworld') => {
    setHeroStageMode(mode);
    setActiveHotspot(mode === '3d' ? HERO_3D_HOTSPOTS[0].id : HERO_REALWORLD_HOTSPOTS[0].id);
  };

  const handleSelectChapter = (idx: number) => {
    setChapterIdx(idx);
    setProgress(0);
  };

  const handleHeroMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const nx = (e.clientX - rect.left) / rect.width - 0.5;
    const ny = (e.clientY - rect.top) / rect.height - 0.5;
    mouseX.set(nx);
    mouseY.set(ny);
  };

  const handleHeroMouseLeave = () => {
    mouseX.set(0);
    mouseY.set(0);
  };

  const scrollToAuth = () => {
    if (session) {
      onEnterDashboard();
      return;
    }
    authSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  };

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);

    const isSetupMode = Boolean(authStatus?.needsSetup);
    if (isSetupMode && password !== confirmPassword) {
      setAuthError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const nextSession = isSetupMode
        ? await authService.setupAdmin(username.trim(), password)
        : await authService.login(username.trim(), password);
      setPassword('');
      setConfirmPassword('');
      onAuthenticated(nextSession);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const currentChapter = VISUAL_CHAPTERS[chapterIdx];
  const currentGuide = QUICK_START_GUIDE[guideStepIdx];
  const activeHotspots =
    heroStageMode === '3d' ? HERO_3D_HOTSPOTS : HERO_REALWORLD_HOTSPOTS;
  const selectedHotspotObj =
    activeHotspots.find((h) => h.id === activeHotspot) ?? activeHotspots[0];

  return (
    <div className="min-h-screen bg-black text-white">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-40 border-b border-[#1F1F1F] bg-black/92 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-[1320px] items-center justify-between gap-8 px-6">
          {/* Zone 1: Single-line Brand Wordmark */}
          <a
            href="#top"
            className="text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0"
          >
            TopoGuard-SDN
          </a>

          {/* Zone 2: 4 Concise Single-Line Text Navigation Links */}
          <nav
            className="hidden md:flex items-center gap-7 text-sm font-medium text-[#B5B5B5]"
            aria-label="Home navigation"
          >
            <a
              href="#realworld"
              className="transition-colors hover:text-white whitespace-nowrap shrink-0"
            >
              Real-World Use
            </a>
            <a
              href="#walkthrough"
              className="transition-colors hover:text-white whitespace-nowrap shrink-0"
            >
              How It Works
            </a>
            <a
              href="#guide"
              className="transition-colors hover:text-white whitespace-nowrap shrink-0"
            >
              Operator Guide
            </a>
            <a
              href="#access"
              className="transition-colors hover:text-white whitespace-nowrap shrink-0"
            >
              Sign In
            </a>
          </nav>

          {/* Zone 3: 1 Primary Action */}
          <div className="shrink-0">
            <button
              type="button"
              onClick={scrollToAuth}
              className="metallic-green-btn inline-flex items-center gap-2 rounded-xl border border-[#3BB78F]/80 px-4 py-2 text-xs font-semibold text-white transition-all whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F]"
            >
              {session ? 'Open Console' : 'Operator Sign In'}
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </header>

      <main id="top">
        {/* 1. Hero Section: Clear Human Value Prop + Dual-Mode Interactive Stage */}
        <section className="mx-auto max-w-[1320px] px-6 pt-12 pb-16 lg:pt-16 lg:pb-20">
          <div className="grid grid-cols-1 gap-10 lg:grid-cols-12 lg:items-stretch">
            {/* Left Copy Column */}
            <div className="lg:col-span-5 flex flex-col justify-between space-y-8">
              <div className="space-y-5">
                <p className="text-xs font-medium text-[#3BB78F]">
                  Topology-Aware SDN Defense · OpenFlow 1.3 · Explainable GNN
                </p>

                <h1 className="text-4xl font-bold tracking-tight text-white sm:text-5xl leading-[1.1] [text-wrap:balance]">
                  Detect SDN Attacks Visually. Mitigate with Confidence.
                </h1>

                <p className="max-w-xl text-base leading-relaxed text-[#B5B5B5]">
                  TopoGuard-SDN turns live OpenFlow telemetry into a clear visual map—spotting DDoS surges, low-and-slow probes, and IP spoofing in seconds, explaining every alert in plain English, and letting operators approve safe containment rules.
                </p>

                <div className="flex flex-wrap items-center gap-3 pt-2">
                  <button
                    type="button"
                    onClick={scrollToAuth}
                    className="metallic-green-btn inline-flex items-center gap-2 rounded-xl border border-[#3BB78F]/80 px-5 py-3 text-sm font-semibold text-white transition-all whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F]"
                  >
                    <Lock className="h-4 w-4" />
                    {session ? 'Enter Live Console' : 'Sign In to Console'}
                  </button>
                  <a
                    href="#guide"
                    className="inline-flex items-center gap-2 rounded-xl border border-[#262626] bg-[#0A0A0A] px-5 py-3 text-sm font-semibold text-white transition-colors hover:border-[#3BB78F] whitespace-nowrap shrink-0"
                  >
                    <BookOpen className="h-4 w-4 text-[#3BB78F]" />
                    Read 5-Step Guide
                  </a>
                </div>
              </div>

              {/* Clean unboxed technical footer line */}
              <div className="border-t border-[#1F1F1F] pt-5 text-xs text-[#B5B5B5] flex flex-wrap items-center gap-x-2.5 gap-y-1">
                <span>Safe Simulation Mode Included</span>
                <span aria-hidden="true">·</span>
                <span>PyTorch Geometric GATv2</span>
                <span aria-hidden="true">·</span>
                <span className="text-white">Ryu OpenFlow Ready</span>
              </div>
            </div>

            {/* Right Interactive Visual Stage (Switchable between Real-World SOC & 3D Topology) */}
            <div className="lg:col-span-7 flex flex-col">
              <div
                onMouseMove={handleHeroMouseMove}
                onMouseLeave={handleHeroMouseLeave}
                style={{ perspective: 1100 }}
                className="relative flex-1 min-h-[360px] lg:min-h-[450px] rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] overflow-hidden"
              >
                <motion.div
                  style={{ rotateX, rotateY, transformStyle: 'preserve-3d' }}
                  className="relative h-full w-full"
                >
                  <AnimatePresence mode="wait">
                    <motion.div
                      key={heroStageMode}
                      initial={{ opacity: 0 }}
                      animate={{ opacity: 1 }}
                      exit={{ opacity: 0 }}
                      transition={{ duration: 0.25 }}
                      className="h-full w-full"
                    >
                      <ResilientMedia
                        src={
                          heroStageMode === 'realworld'
                            ? '/src/assets/images/realworld_soc_operations_1797679526257.jpg'
                            : '/src/assets/images/hero_sdn_3d_network_1797618545368.jpg'
                        }
                        alt={
                          heroStageMode === 'realworld'
                            ? 'Real-world Security Operations Center analysts inspecting live green network topology and red DDoS spike telemetry'
                            : '3D isometric Software-Defined Network architecture showing Ryu controller, emerald switches, and an isolated red threat stream'
                        }
                        className="h-full w-full object-cover"
                      />
                    </motion.div>
                  </AnimatePresence>

                  {/* Measured Contrast Scrim */}
                  <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black/90 via-black/25 to-black/35" />

                  {/* Stage View Switcher */}
                  <div className="absolute left-4 top-4 z-10 inline-flex items-center gap-1 rounded-xl border border-[#262626] bg-black/80 p-1 backdrop-blur-md">
                    <button
                      type="button"
                      onClick={() => handleStageModeSwitch('realworld')}
                      className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                        heroStageMode === 'realworld'
                          ? 'bg-[#145943]/40 text-white border border-[#3BB78F]/70'
                          : 'text-[#B5B5B5] hover:text-white border border-transparent'
                      }`}
                    >
                      Real-World SOC
                    </button>
                    <button
                      type="button"
                      onClick={() => handleStageModeSwitch('3d')}
                      className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                        heroStageMode === '3d'
                          ? 'bg-[#145943]/40 text-white border border-[#3BB78F]/70'
                          : 'text-[#B5B5B5] hover:text-white border border-transparent'
                      }`}
                    >
                      3D Topology
                    </button>
                  </div>

                  {/* Interactive Clickable Hotspots */}
                  {activeHotspots.map((spot) => {
                    const isSelected = spot.id === activeHotspot;
                    const isRed = spot.tone === 'red';
                    return (
                      <button
                        key={spot.id}
                        type="button"
                        onClick={() => setActiveHotspot(spot.id)}
                        style={{ left: spot.x, top: spot.y }}
                        aria-label={`Inspect ${spot.label}`}
                        className={`absolute -translate-x-1/2 -translate-y-1/2 flex h-8 w-8 items-center justify-center rounded-full border transition-transform duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white ${
                          isRed
                            ? isSelected
                              ? 'scale-[1.15] border-white bg-[#D93852] glow-red'
                              : 'border-[#D93852] bg-[#8F162B]/85 hover:scale-110'
                            : isSelected
                            ? 'scale-[1.15] border-white bg-[#3BB78F] glow-green'
                            : 'border-[#3BB78F] bg-[#145943]/85 hover:scale-110'
                        }`}
                      >
                        <span className="h-2.5 w-2.5 rounded-full bg-white" />
                      </button>
                    );
                  })}

                  {/* Bottom Interactive Inspector Readout */}
                  <div className="absolute inset-x-4 bottom-4 flex flex-col gap-2 rounded-xl border border-[#262626] bg-black/88 px-4 py-3 backdrop-blur-md sm:flex-row sm:items-center sm:justify-between">
                    <div>
                      <p
                        className={`text-xs font-semibold ${
                          selectedHotspotObj.tone === 'red'
                            ? 'text-[#D93852]'
                            : 'text-[#3BB78F]'
                        }`}
                      >
                        {selectedHotspotObj.label}
                      </p>
                      <p className="mt-0.5 text-xs text-[#B5B5B5]">
                        {selectedHotspotObj.detail}
                      </p>
                    </div>
                    <span className="font-mono text-[11px] text-[#B5B5B5] whitespace-nowrap shrink-0">
                      Click markers to inspect
                    </span>
                  </div>
                </motion.div>
              </div>
            </div>
          </div>

          {/* 4-Column Full-Width Outcome Strip */}
          <div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
              <p className="text-xs text-[#B5B5B5]">Flow Telemetry Window</p>
              <p className="mt-1.5 font-mono text-lg font-bold tabular-nums text-white">
                Every 3.0 s
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                Continuous OpenFlow 1.3 switch statistics polling
              </p>
            </div>
            <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
              <p className="text-xs text-[#B5B5B5]">Attack Source Pinpointing</p>
              <p className="mt-1.5 font-mono text-lg font-bold text-[#3BB78F]">
                Top-1 / Top-3 Rank
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                Graph attention traces origin hosts and hop-by-hop paths
              </p>
            </div>
            <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
              <p className="text-xs text-[#B5B5B5]">Spoofing Protection</p>
              <p className="mt-1.5 font-mono text-lg font-bold text-white">
                IP–MAC–Port Trust
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                Flags forged hardware identities before alerting
              </p>
            </div>
            <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
              <p className="text-xs text-[#B5B5B5]">Containment Safety</p>
              <p className="mt-1.5 font-mono text-lg font-bold text-[#D93852]">
                Human Approval Gate
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                Timed Ryu rules with whitelists and recovery checks
              </p>
            </div>
          </div>
        </section>

        {/* 2. Real-World Deployment Scenarios (Asymmetric Editorial Bento Grid) */}
        <section
          id="realworld"
          className="border-t border-[#1F1F1F] bg-[#050505] py-16"
        >
          <div className="mx-auto max-w-[1320px] px-6">
            <div className="max-w-2xl">
              <p className="text-xs font-medium text-[#3BB78F]">
                Built for Real Network Environments
              </p>
              <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-white sm:text-3xl [text-wrap:balance]">
                Where Topology-Aware SDN Defense Protects Operations
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-[#B5B5B5]">
                From 24/7 SOC command desks to enterprise OpenFlow switch aisles, TopoGuard-SDN bridges machine learning detection with practical operator workflows.
              </p>
            </div>

            {/* Asymmetric Bento Grid — Row 1 (7 / 5 split) */}
            <div className="mt-8 grid grid-cols-1 gap-6 lg:grid-cols-12">
              <article className="lg:col-span-7 overflow-hidden rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] flex flex-col">
                <div className="relative aspect-[16/9] w-full overflow-hidden border-b border-[#1F1F1F]">
                  <ResilientMedia
                    src="/src/assets/images/realworld_soc_operations_1797679526257.jpg"
                    alt="Security operations analysts monitoring SDN topology maps and DDoS alert curves on multi-display workstations"
                    className="h-full w-full object-cover transition-transform duration-300 hover:scale-[1.03]"
                  />
                  <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black/75 via-transparent to-transparent" />
                  <p className="absolute bottom-3.5 left-4 text-xs font-medium text-[#3BB78F]">
                    01. Security Operations Centers
                  </p>
                </div>
                <div className="p-6 flex-1 flex flex-col justify-between gap-4">
                  <div>
                    <h3 className="text-lg font-semibold text-white">
                      Plain-English Incident Triage Under Pressure
                    </h3>
                    <p className="mt-2 text-sm leading-relaxed text-[#B5B5B5]">
                      During a volumetric SYN flood, Tier-1 analysts do not have time to decode raw neural network weights. TopoGuard pairs every red alert with a clear English sentence—identifying which host flooded which target, how fast packets surged, and which switch port carried the traffic.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-[#1A1A1A] pt-3.5 text-xs text-[#B5B5B5]">
                    <span className="font-mono text-[#3BB78F]">Feature Saliency</span>
                    <span aria-hidden="true">·</span>
                    <span>Ranked Origin Hosts</span>
                    <span aria-hidden="true">·</span>
                    <span>Exportable Audit Logs</span>
                  </div>
                </div>
              </article>

              <article className="lg:col-span-5 overflow-hidden rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] flex flex-col">
                <div className="relative aspect-[4/3] w-full overflow-hidden border-b border-[#1F1F1F]">
                  <ResilientMedia
                    src="/src/assets/images/realworld_datacenter_switches_1797679527786.jpg"
                    alt="Enterprise data center rack with OpenFlow switches, neatly routed fiber cables, green port LEDs, and a crimson alert port"
                    className="h-full w-full object-cover transition-transform duration-300 hover:scale-[1.03]"
                  />
                  <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black/75 via-transparent to-transparent" />
                  <p className="absolute bottom-3.5 left-4 text-xs font-medium text-[#D93852]">
                    02. Data Center Switch Fabrics
                  </p>
                </div>
                <div className="p-6 flex-1 flex flex-col justify-between gap-4">
                  <div>
                    <h3 className="text-lg font-semibold text-white">
                      Surgical Edge-Port Isolation via OpenFlow 1.3
                    </h3>
                    <p className="mt-2 text-sm leading-relaxed text-[#B5B5B5]">
                      Instead of shutting down an entire subnet, Ryu installs targeted priority drop or meter-band rules on the exact ingress switch port—keeping neighboring racks and clean services online.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-[#1A1A1A] pt-3.5 text-xs text-[#B5B5B5]">
                    <span className="font-mono text-[#D93852]">Timed Flow Rules</span>
                    <span aria-hidden="true">·</span>
                    <span>Target Whitelist Guard</span>
                  </div>
                </div>
              </article>
            </div>

            {/* Asymmetric Bento Grid — Row 2 (5 / 7 split) */}
            <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
              <article className="lg:col-span-5 overflow-hidden rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] flex flex-col">
                <div className="relative aspect-[4/3] w-full overflow-hidden border-b border-[#1F1F1F]">
                  <ResilientMedia
                    src="/src/assets/images/realworld_network_engineer_1797679529095.jpg"
                    alt="Network security engineer seated at a dark workstation verifying live SDN topology and traffic status"
                    className="h-full w-full object-cover transition-transform duration-300 hover:scale-[1.03]"
                  />
                  <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black/75 via-transparent to-transparent" />
                  <p className="absolute bottom-3.5 left-4 text-xs font-medium text-[#3BB78F]">
                    03. Operator-in-the-Loop Control
                  </p>
                </div>
                <div className="p-6 flex-1 flex flex-col justify-between gap-4">
                  <div>
                    <h3 className="text-lg font-semibold text-white">
                      Confidence Before Every Blocking Decision
                    </h3>
                    <p className="mt-2 text-sm leading-relaxed text-[#B5B5B5]">
                      Operators review recommended Monitor, Rate-Limit, or Block actions with full visibility into IP–MAC–port trust scores—then verify traffic recovery automatically after approval.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-[#1A1A1A] pt-3.5 text-xs text-[#B5B5B5]">
                    <span className="font-mono text-[#3BB78F]">JWT Protected</span>
                    <span aria-hidden="true">·</span>
                    <span>One-Click Rollback</span>
                  </div>
                </div>
              </article>

              <article className="lg:col-span-7 overflow-hidden rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] flex flex-col">
                <div className="relative aspect-[16/9] w-full overflow-hidden border-b border-[#1F1F1F]">
                  <ResilientMedia
                    src="/src/assets/images/realworld_fiber_backbone_1797679528048.jpg"
                    alt="Close-up of enterprise core network switch chassis and high-speed SFP fiber-optic backbone transceivers"
                    className="h-full w-full object-cover transition-transform duration-300 hover:scale-[1.03]"
                  />
                  <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black/75 via-transparent to-transparent" />
                  <p className="absolute bottom-3.5 left-4 text-xs font-medium text-[#3BB78F]">
                    04. High-Speed Backbone Resilience
                  </p>
                </div>
                <div className="p-6 flex-1 flex flex-col justify-between gap-4">
                  <div>
                    <h3 className="text-lg font-semibold text-white">
                      Resilient Against Low-and-Slow &amp; Spoofed Evasion
                    </h3>
                    <p className="mt-2 text-sm leading-relaxed text-[#B5B5B5]">
                      Classic threshold firewalls miss slow-rate probes and get misled by spoofed source IPs. Because TopoGuard evaluates multi-hop graph structure alongside hardware port bindings, stealth attacks stand out clearly before backbone links degrade.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-[#1A1A1A] pt-3.5 text-xs text-[#B5B5B5]">
                    <span className="font-mono text-[#3BB78F]">Adversarial Training</span>
                    <span aria-hidden="true">·</span>
                    <span>Low-and-Slow Detection</span>
                    <span aria-hidden="true">·</span>
                    <span>Spoofing Defense</span>
                  </div>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* 3. Interactive 4-Stage Visual Architecture Walkthrough */}
        <section id="walkthrough" className="border-t border-[#1F1F1F] bg-black py-16">
          <div className="mx-auto max-w-[1320px] px-6">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
              <div className="max-w-2xl">
                <p className="text-xs font-medium text-[#3BB78F]">
                  Interactive Visual Walkthrough
                </p>
                <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-white sm:text-3xl [text-wrap:balance]">
                  How TopoGuard-SDN Protects a Network in Four Clear Stages
                </h2>
              </div>

              <button
                type="button"
                onClick={() => setIsPlaying((p) => !p)}
                className="inline-flex items-center gap-2 rounded-xl border border-[#262626] bg-[#0A0A0A] px-4 py-2 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F] whitespace-nowrap shrink-0 self-start sm:self-auto"
              >
                {isPlaying ? (
                  <>
                    <Pause className="h-3.5 w-3.5 text-[#3BB78F]" />
                    Pause Tour
                  </>
                ) : (
                  <>
                    <Play className="h-3.5 w-3.5 text-[#3BB78F]" />
                    Resume Tour
                  </>
                )}
              </button>
            </div>

            <div className="mt-8 grid grid-cols-1 gap-6 lg:grid-cols-12 items-stretch">
              {/* Visual Stage */}
              <div className="lg:col-span-8 relative overflow-hidden rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] min-h-[360px] sm:min-h-[440px]">
                <AnimatePresence mode="wait">
                  <motion.div
                    key={currentChapter.id}
                    initial={{ opacity: 0, scale: 1.03 }}
                    animate={{ opacity: 1, scale: 1 }}
                    exit={{ opacity: 0, scale: 0.99 }}
                    transition={{ duration: 0.4, ease: [0.16, 1, 0.3, 1] }}
                    className="relative h-full w-full min-h-[360px] sm:min-h-[440px]"
                  >
                    <ResilientMedia
                      src={currentChapter.image}
                      alt={currentChapter.title}
                      className="h-full w-full object-cover"
                    />
                    <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black via-black/55 to-transparent" />

                    <div className="absolute inset-x-0 bottom-0 p-6">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div>
                          <p className="font-mono text-xs text-[#3BB78F]">
                            Stage {currentChapter.index} · {currentChapter.subtitle}
                          </p>
                          <h3 className="mt-1 text-xl font-bold text-white">
                            {currentChapter.title}
                          </h3>
                        </div>
                        <div className="text-right">
                          <p className="text-[11px] text-[#B5B5B5]">
                            {currentChapter.metricLabel}
                          </p>
                          <p
                            className={`font-mono text-sm font-bold ${
                              currentChapter.accent === 'red'
                                ? 'text-[#D93852]'
                                : 'text-[#3BB78F]'
                            }`}
                          >
                            {currentChapter.metricValue}
                          </p>
                        </div>
                      </div>

                      <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div>
                          <p className="text-[11px] font-semibold text-white">
                            What Happens
                          </p>
                          <p className="mt-1 text-xs leading-relaxed text-[#B5B5B5]">
                            {currentChapter.whatHappens}
                          </p>
                        </div>
                        <div>
                          <p className="text-[11px] font-semibold text-[#3BB78F]">
                            Why It Matters
                          </p>
                          <p className="mt-1 text-xs leading-relaxed text-[#B5B5B5]">
                            {currentChapter.whyItMatters}
                          </p>
                        </div>
                      </div>

                      <div className="mt-4 h-1 w-full overflow-hidden rounded-full bg-[#202020]">
                        <div
                          className="h-full transition-all duration-100"
                          style={{
                            width: `${progress}%`,
                            backgroundColor:
                              currentChapter.accent === 'red' ? '#D93852' : '#3BB78F',
                          }}
                        />
                      </div>
                    </div>
                  </motion.div>
                </AnimatePresence>
              </div>

              {/* Chapter Selector Rail */}
              <div className="lg:col-span-4 flex flex-col justify-between gap-3">
                {VISUAL_CHAPTERS.map((chap, idx) => {
                  const active = idx === chapterIdx;
                  return (
                    <button
                      key={chap.id}
                      type="button"
                      onClick={() => handleSelectChapter(idx)}
                      className={`flex-1 rounded-2xl border p-4 text-left transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F] ${
                        active
                          ? chap.accent === 'red'
                            ? 'border-[#D93852] bg-[#180A0D] glow-red'
                            : 'border-[#3BB78F] bg-[#0A1C16] glow-green'
                          : 'border-[#1F1F1F] bg-[#0A0A0A] hover:border-[#333333]'
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs font-mono">
                        <span
                          className={
                            active
                              ? chap.accent === 'red'
                                ? 'text-[#D93852] font-bold'
                                : 'text-[#3BB78F] font-bold'
                              : 'text-[#B5B5B5]'
                          }
                        >
                          {chap.index}. {chap.subtitle}
                        </span>
                        <span className="text-[#B5B5B5]">{active ? 'Viewing' : ''}</span>
                      </div>
                      <p className="mt-1.5 text-sm font-semibold text-white">
                        {chap.title}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </section>

        {/* 4. Interactive User-Friendly 5-Step Operator Guide & Visual Legend */}
        <section
          id="guide"
          className="border-t border-[#1F1F1F] bg-[#050505] py-16"
        >
          <div className="mx-auto max-w-[1320px] px-6">
            <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
              <div className="max-w-2xl">
                <p className="text-xs font-medium text-[#3BB78F]">
                  Interactive Onboarding Handbook
                </p>
                <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-white sm:text-3xl [text-wrap:balance]">
                  First Time Here? Master the Console in 5 Simple Steps
                </h2>
                <p className="mt-2 text-sm leading-relaxed text-[#B5B5B5]">
                  Follow this interactive walkthrough to run your first end-to-end attack simulation, inspect the explanation, and verify safe mitigation.
                </p>
              </div>
              <button
                type="button"
                onClick={scrollToAuth}
                className="inline-flex items-center gap-2 rounded-xl border border-[#262626] bg-[#0A0A0A] px-4 py-2.5 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F] whitespace-nowrap shrink-0 self-start md:self-auto"
              >
                {session ? 'Jump Into Console' : 'Sign In & Try Now'}
                <ArrowRight className="h-3.5 w-3.5 text-[#3BB78F]" />
              </button>
            </div>

            {/* Interactive Horizontal Step Selector */}
            <div
              className="mt-8 grid grid-cols-2 gap-2.5 sm:grid-cols-5"
              role="tablist"
              aria-label="5-step quick start guide"
            >
              {QUICK_START_GUIDE.map((item, idx) => {
                const isSelected = idx === guideStepIdx;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="tab"
                    aria-selected={isSelected}
                    onClick={() => setGuideStepIdx(idx)}
                    className={`rounded-xl border px-4 py-3 text-left transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F] ${
                      isSelected
                        ? item.accent === 'red'
                          ? 'border-[#D93852] bg-[#180A0D] glow-red'
                          : 'border-[#3BB78F] bg-[#0A1C16] glow-green'
                        : 'border-[#1F1F1F] bg-[#0A0A0A] hover:border-[#333333]'
                    }`}
                  >
                    <p
                      className={`font-mono text-xs font-bold ${
                        isSelected
                          ? item.accent === 'red'
                            ? 'text-[#D93852]'
                            : 'text-[#3BB78F]'
                          : 'text-[#B5B5B5]'
                      }`}
                    >
                      Step {item.step}
                    </p>
                    <p className="mt-1 text-sm font-semibold text-white truncate">
                      {item.shortLabel}
                    </p>
                  </button>
                );
              })}
            </div>

            {/* Guide Detail + Visual Language Legend */}
            <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12 items-stretch">
              {/* Active Step Card */}
              <div className="lg:col-span-8 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-6 sm:p-8 flex flex-col justify-between gap-6">
                <div className="space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1F1F1F] pb-4">
                    <div>
                      <p
                        className={`font-mono text-xs font-semibold ${
                          currentGuide.accent === 'red'
                            ? 'text-[#D93852]'
                            : 'text-[#3BB78F]'
                        }`}
                      >
                        Step {currentGuide.step} of 05
                      </p>
                      <h3 className="mt-1 text-xl font-bold text-white">
                        {currentGuide.title}
                      </h3>
                    </div>
                    <Compass className="h-5 w-5 text-[#3BB78F]" />
                  </div>

                  <p className="text-sm text-[#B5B5B5]">
                    <span className="font-semibold text-white">Goal:</span>{' '}
                    {currentGuide.goal}
                  </p>

                  <ol className="space-y-3">
                    {currentGuide.instructions.map((line, i) => (
                      <li key={i} className="flex items-start gap-3 text-sm text-white">
                        <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-[#2C2C2C] bg-[#111111] font-mono text-[11px] font-semibold text-[#3BB78F]">
                          {i + 1}
                        </span>
                        <span className="leading-relaxed text-[#E5E5E5]">{line}</span>
                      </li>
                    ))}
                  </ol>

                  <div className="grid grid-cols-1 gap-4 pt-2 sm:grid-cols-2">
                    <div className="rounded-xl border border-[#1E1E1E] bg-[#111111] p-4">
                      <p className="text-xs font-semibold text-white">
                        What You Will See on Screen
                      </p>
                      <p className="mt-1.5 text-xs leading-relaxed text-[#B5B5B5]">
                        {currentGuide.screenCue}
                      </p>
                    </div>
                    <div className="rounded-xl border border-[#1E1E1E] bg-[#111111] p-4">
                      <p className="text-xs font-semibold text-[#3BB78F]">
                        Operator Tip
                      </p>
                      <p className="mt-1.5 text-xs leading-relaxed text-[#B5B5B5]">
                        {currentGuide.tip}
                      </p>
                    </div>
                  </div>
                </div>

                {/* Next / Previous Step Footer */}
                <div className="flex items-center justify-between border-t border-[#1F1F1F] pt-4">
                  <button
                    type="button"
                    onClick={() =>
                      setGuideStepIdx((prev) =>
                        prev === 0 ? QUICK_START_GUIDE.length - 1 : prev - 1
                      )
                    }
                    className="rounded-xl border border-[#262626] bg-[#111111] px-4 py-2 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F] whitespace-nowrap"
                  >
                    Previous Step
                  </button>
                  {guideStepIdx < QUICK_START_GUIDE.length - 1 ? (
                    <button
                      type="button"
                      onClick={() => setGuideStepIdx((prev) => prev + 1)}
                      className="metallic-green-btn inline-flex items-center gap-1.5 rounded-xl border border-[#3BB78F]/80 px-4 py-2 text-xs font-semibold text-white transition-all whitespace-nowrap"
                    >
                      Next: {QUICK_START_GUIDE[guideStepIdx + 1].shortLabel}
                      <ChevronRight className="h-3.5 w-3.5" />
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={scrollToAuth}
                      className="metallic-green-btn inline-flex items-center gap-1.5 rounded-xl border border-[#3BB78F]/80 px-4 py-2 text-xs font-semibold text-white transition-all whitespace-nowrap"
                    >
                      {session ? 'Open Console Now' : 'Sign In & Start Drill'}
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>

              {/* Visual Color & Shape Cheat Sheet */}
              <div className="lg:col-span-4 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-6 flex flex-col justify-between gap-6">
                <div>
                  <h3 className="text-base font-semibold text-white">
                    Visual Color &amp; Topology Guide
                  </h3>
                  <p className="mt-1 text-xs text-[#B5B5B5]">
                    Every screen follows two high-contrast signal colors and three hardware shapes so you can read threats at a glance.
                  </p>

                  {/* Color Meaning */}
                  <div className="mt-5 space-y-3 border-t border-[#1F1F1F] pt-4">
                    <p className="text-xs font-semibold text-white">Signal Colors</p>
                    <div className="flex items-start gap-3">
                      <span
                        aria-hidden="true"
                        className="mt-1 h-3.5 w-3.5 shrink-0 rounded-sm border border-[#7FE0BE] bg-[#145943]"
                      />
                      <div>
                        <p className="text-xs font-semibold text-[#3BB78F]">
                          Metallic Green — Safe &amp; Verified
                        </p>
                        <p className="text-xs text-[#B5B5B5]">
                          Healthy traffic, trusted IP–MAC–port bindings, and verified post-mitigation recovery.
                        </p>
                      </div>
                    </div>
                    <div className="flex items-start gap-3">
                      <span
                        aria-hidden="true"
                        className="mt-1 h-3.5 w-3.5 shrink-0 rounded-sm border border-[#F28496] bg-[#8F162B]"
                      />
                      <div>
                        <p className="text-xs font-semibold text-[#D93852]">
                          Metallic Red — Threat or Blocked
                        </p>
                        <p className="text-xs text-[#B5B5B5]">
                          Suspicious hosts, DDoS attack paths, spoofing mismatches, and active OpenFlow drops.
                        </p>
                      </div>
                    </div>
                  </div>

                  {/* Topology Shapes */}
                  <div className="mt-5 space-y-3 border-t border-[#1F1F1F] pt-4">
                    <p className="text-xs font-semibold text-white">Network Map Shapes</p>
                    <div className="flex items-center gap-3 text-xs text-[#B5B5B5]">
                      <svg width="22" height="22" viewBox="0 0 24 24" className="shrink-0" aria-hidden="true">
                        <polygon
                          points="12,2 21,7 21,17 12,22 3,17 3,7"
                          fill="#145943"
                          stroke="#3BB78F"
                          strokeWidth="1.8"
                        />
                      </svg>
                      <span>
                        <strong className="text-white">Hexagon</strong> — Centralized Ryu SDN Controller
                      </span>
                    </div>
                    <div className="flex items-center gap-3 text-xs text-[#B5B5B5]">
                      <svg width="22" height="22" viewBox="0 0 24 24" className="shrink-0" aria-hidden="true">
                        <rect
                          x="4"
                          y="4"
                          width="16"
                          height="16"
                          rx="3"
                          fill="#145943"
                          stroke="#3BB78F"
                          strokeWidth="1.8"
                        />
                      </svg>
                      <span>
                        <strong className="text-white">Square</strong> — OpenFlow 1.3 Network Switch
                      </span>
                    </div>
                    <div className="flex items-center gap-3 text-xs text-[#B5B5B5]">
                      <svg width="22" height="22" viewBox="0 0 24 24" className="shrink-0" aria-hidden="true">
                        <circle
                          cx="12"
                          cy="12"
                          r="8"
                          fill="#145943"
                          stroke="#3BB78F"
                          strokeWidth="1.8"
                        />
                      </svg>
                      <span>
                        <strong className="text-white">Circle</strong> — Connected Endpoint Host
                      </span>
                    </div>
                  </div>
                </div>

                <p className="border-t border-[#1F1F1F] pt-3 text-[11px] text-[#B5B5B5]">
                  Need help later? Open the built-in <span className="text-white font-medium">Quick Guide</span> drawer anytime inside the dashboard.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* 5. Operator Access & JWT Sign-In Section */}
        <section
          id="access"
          ref={authSectionRef}
          className="border-t border-[#1F1F1F] bg-black py-16"
        >
          <div className="mx-auto max-w-[1320px] px-6">
            <div className="grid grid-cols-1 gap-10 lg:grid-cols-12 items-start">
              {/* Left: Plain-English Security & Access Overview */}
              <div className="lg:col-span-6 space-y-6">
                <div>
                  <p className="text-xs font-medium text-[#3BB78F]">
                    Protected Operator Access
                  </p>
                  <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-white sm:text-3xl [text-wrap:balance]">
                    Sign In to Launch the Live TopoGuard-SDN Console
                  </h2>
                  <p className="mt-3 text-sm leading-relaxed text-[#B5B5B5]">
                    Because mitigation rules change how switches forward packets, operator access is guarded by server-signed HS256 JSON Web Tokens (JWT) sent strictly via <code className="text-white">Authorization: Bearer</code> headers and kept only in memory.
                  </p>
                </div>

                <div className="space-y-4 border-t border-[#1F1F1F] pt-5 text-sm">
                  <div className="flex items-start gap-3">
                    <ShieldCheck className="mt-0.5 h-4 w-4 text-[#3BB78F] shrink-0" />
                    <div>
                      <p className="font-semibold text-white">Simple First-Run Setup</p>
                      <p className="text-xs text-[#B5B5B5]">
                        If no password has been created yet, pick any username and 6+ character password right here to claim your operator account.
                      </p>
                    </div>
                  </div>
                  <div className="flex items-start gap-3">
                    <KeyRound className="mt-0.5 h-4 w-4 text-[#3BB78F] shrink-0" />
                    <div>
                      <p className="font-semibold text-white">Salted Scrypt &amp; Instant Revocation</p>
                      <p className="text-xs text-[#B5B5B5]">
                        Credentials are hashed with scrypt on the server, and clicking Sign Out immediately invalidates your active JWT token.
                      </p>
                    </div>
                  </div>
                  <div className="flex items-start gap-3">
                    <BookOpen className="mt-0.5 h-4 w-4 text-[#3BB78F] shrink-0" />
                    <div>
                      <p className="font-semibold text-white">Guided 9-Tab SOC Workspace</p>
                      <p className="text-xs text-[#B5B5B5]">
                        Includes an interactive in-app Quick Guide drawer with a live 5-step defense checklist tailored to each tab.
                      </p>
                    </div>
                  </div>
                </div>
              </div>

              {/* Right: Clean JWT Login / First-Run Setup Card */}
              <div className="lg:col-span-6">
                <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-6 sm:p-8">
                  {session ? (
                    <div className="space-y-5">
                      <div className="flex items-center gap-3">
                        <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#3BB78F] bg-[#145943]/20 text-[#3BB78F]">
                          <UserCheck className="h-5 w-5" />
                        </span>
                        <div>
                          <p className="text-sm font-semibold text-white">
                            Signed in as {session.user.username}
                          </p>
                          <p className="text-xs text-[#B5B5B5]">
                            {session.user.role} · Active HS256 JWT Session
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={onEnterDashboard}
                        className="metallic-green-btn inline-flex w-full items-center justify-center gap-2 rounded-xl border border-[#3BB78F]/80 px-5 py-3 text-sm font-semibold text-white transition-all"
                      >
                        Enter TopoGuard-SDN Dashboard
                        <ArrowRight className="h-4 w-4" />
                      </button>
                    </div>
                  ) : statusLoading ? (
                    <div className="space-y-4 animate-pulse">
                      <div className="h-6 w-48 rounded bg-[#161616]" />
                      <div className="h-11 w-full rounded-xl bg-[#161616]" />
                      <div className="h-11 w-full rounded-xl bg-[#161616]" />
                      <div className="h-11 w-full rounded-xl bg-[#161616]" />
                    </div>
                  ) : (
                    <form onSubmit={handleAuthSubmit} className="space-y-5">
                      <div className="border-b border-[#1F1F1F] pb-4">
                        <h3 className="text-lg font-semibold text-white">
                          {authStatus?.needsSetup
                            ? 'Create Operator Credentials'
                            : 'Operator Sign In'}
                        </h3>
                        <p className="mt-1 text-xs text-[#B5B5B5]">
                          {authStatus?.needsSetup
                            ? 'First-time setup: create a username and password to issue your signed JWT session.'
                            : 'Enter your operator username and password to unlock the SOC dashboard.'}
                        </p>
                      </div>

                      {authError && (
                        <div
                          role="alert"
                          className="rounded-xl border border-[#D93852] bg-[#1A0A0E] px-4 py-3 text-xs text-white"
                        >
                          {authError}
                        </div>
                      )}

                      <div className="space-y-1.5">
                        <label
                          htmlFor="login-username"
                          className="block text-xs font-medium text-[#B5B5B5]"
                        >
                          Operator Username
                        </label>
                        <input
                          id="login-username"
                          type="text"
                          required
                          autoComplete="username"
                          value={username}
                          onChange={(e) => {
                            setUsername(e.target.value);
                            if (authError) setAuthError(null);
                          }}
                          placeholder={authStatus?.usernameHint || 'admin'}
                          className="h-11 w-full rounded-xl border border-[#262626] bg-[#111111] px-3.5 text-sm text-white placeholder-[#666666] focus:border-[#3BB78F] focus:outline-none"
                        />
                      </div>

                      <div className="space-y-1.5">
                        <label
                          htmlFor="login-password"
                          className="block text-xs font-medium text-[#B5B5B5]"
                        >
                          {authStatus?.needsSetup ? 'Create Password' : 'Password'}
                        </label>
                        <div className="relative">
                          <input
                            id="login-password"
                            type={showPassword ? 'text' : 'password'}
                            required
                            minLength={authStatus?.needsSetup ? 6 : 1}
                            autoComplete={
                              authStatus?.needsSetup ? 'new-password' : 'current-password'
                            }
                            value={password}
                            onChange={(e) => {
                              setPassword(e.target.value);
                              if (authError) setAuthError(null);
                            }}
                            placeholder={
                              authStatus?.needsSetup
                                ? 'Minimum 6 characters'
                                : 'Enter password'
                            }
                            className="h-11 w-full rounded-xl border border-[#262626] bg-[#111111] pl-3.5 pr-10 text-sm text-white placeholder-[#666666] focus:border-[#3BB78F] focus:outline-none"
                          />
                          <button
                            type="button"
                            onClick={() => setShowPassword((s) => !s)}
                            aria-label={showPassword ? 'Hide password' : 'Show password'}
                            className="absolute right-3 top-1/2 -translate-y-1/2 text-[#B5B5B5] hover:text-white"
                          >
                            {showPassword ? (
                              <EyeOff className="h-4 w-4" />
                            ) : (
                              <Eye className="h-4 w-4" />
                            )}
                          </button>
                        </div>
                      </div>

                      {authStatus?.needsSetup && (
                        <div className="space-y-1.5">
                          <label
                            htmlFor="login-confirm-password"
                            className="block text-xs font-medium text-[#B5B5B5]"
                          >
                            Confirm Password
                          </label>
                          <input
                            id="login-confirm-password"
                            type={showPassword ? 'text' : 'password'}
                            required
                            minLength={6}
                            autoComplete="new-password"
                            value={confirmPassword}
                            onChange={(e) => {
                              setConfirmPassword(e.target.value);
                              if (authError) setAuthError(null);
                            }}
                            placeholder="Re-enter password"
                            className="h-11 w-full rounded-xl border border-[#262626] bg-[#111111] px-3.5 text-sm text-white placeholder-[#666666] focus:border-[#3BB78F] focus:outline-none"
                          />
                        </div>
                      )}

                      <button
                        type="submit"
                        disabled={submitting}
                        className="metallic-green-btn inline-flex h-11 w-full items-center justify-center gap-2 rounded-xl border border-[#3BB78F]/80 px-5 text-sm font-semibold text-white transition-all disabled:opacity-60"
                      >
                        <CheckCircle2 className="h-4 w-4" />
                        {submitting
                          ? 'Verifying Session...'
                          : authStatus?.needsSetup
                          ? 'Create Account & Enter Console'
                          : 'Sign In & Open Dashboard'}
                      </button>

                      <p className="text-[11px] leading-relaxed text-[#B5B5B5]">
                        {authStatus?.needsSetup
                          ? 'First-run setup locks automatically once saved. You can also set ADMIN_PASSWORD and JWT_SECRET via environment secrets.'
                          : 'Your JWT token is verified on the server and cleared automatically when you sign out or reload.'}
                      </p>
                    </form>
                  )}
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-[#1F1F1F] bg-black py-8">
        <div className="mx-auto flex max-w-[1320px] flex-col gap-3 px-6 text-xs text-[#B5B5B5] sm:flex-row sm:items-center sm:justify-between">
          <span>TopoGuard-SDN · Topology-Aware SDN Security Console</span>
          <div className="flex flex-wrap items-center gap-4">
            <a href="#realworld" className="hover:text-white transition-colors">
              Real-World Use
            </a>
            <a href="#walkthrough" className="hover:text-white transition-colors">
              How It Works
            </a>
            <a href="#guide" className="hover:text-white transition-colors">
              Operator Guide
            </a>
            <a href="#access" className="hover:text-white transition-colors">
              Sign In
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
};
