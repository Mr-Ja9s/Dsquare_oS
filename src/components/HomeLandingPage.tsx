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
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Layers,
  Lock,
  Pause,
  Play,
  ShieldCheck,
  Sparkles,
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
  description: string;
  image: string;
  metricLabel: string;
  metricValue: string;
  accent: 'green' | 'red';
}

const VISUAL_CHAPTERS: VisualChapter[] = [
  {
    id: 'topology',
    index: '01',
    title: 'SDN Control & Data Plane',
    subtitle: 'Mininet Switches + Ryu OpenFlow 1.3',
    description:
      'OpenFlow 1.3 switches stream live flow statistics every 3 seconds to the centralized Ryu controller, maintaining a continuous real-time view of every host and link.',
    image: '/src/assets/images/hero_sdn_3d_network_1797618545368.jpg',
    metricLabel: 'Telemetry Window',
    metricValue: '3.0 s OpenFlow Poll',
    accent: 'green',
  },
  {
    id: 'gnn',
    index: '02',
    title: 'Topology-Aware GNN Localization',
    subtitle: 'GATv2 Edge Classifier + Attribution',
    description:
      'Active flows and switch links form a dynamic graph tensor. Multi-head graph attention detects DDoS bursts and low-and-slow anomalies while ranking suspicious source hosts.',
    image: '/src/assets/images/gnn_graph_3d_engine_1797618544934.jpg',
    metricLabel: 'Localization Output',
    metricValue: 'Top-1 / Top-3 Sources',
    accent: 'red',
  },
  {
    id: 'trust',
    index: '03',
    title: 'IP–MAC–Port Trust Verification',
    subtitle: 'Spoofing & Adversarial Resilience',
    description:
      'Hardware binding verification cross-checks every observed source IP, MAC address, and switch port, immediately penalizing spoofed identities inside graph message passing.',
    image: '/src/assets/images/trust_verification_3d_1797618544773.jpg',
    metricLabel: 'Identity Guard',
    metricValue: 'Live Binding Checks',
    accent: 'green',
  },
  {
    id: 'mitigation',
    index: '04',
    title: 'Approval-Gated Ryu Mitigation',
    subtitle: 'Closed-Loop OpenFlow Enforcement',
    description:
      'Risk-tiered policies recommend Monitor, Rate-Limit, or Block rules. After operator sign-off, Ryu pushes timed OpenFlow rules and verifies target traffic recovery.',
    image: '/src/assets/images/mitigation_shield_3d_1797618544977.jpg',
    metricLabel: 'Policy Safeguard',
    metricValue: 'Whitelist + Expiry',
    accent: 'green',
  },
];

const HERO_HOTSPOTS = [
  {
    id: 'controller',
    label: 'Ryu Controller c0',
    detail: 'Centralized OpenFlow 1.3 telemetry & flow rule enforcement.',
    x: '50%',
    y: '46%',
    tone: 'green' as const,
  },
  {
    id: 'threat',
    label: 'Isolated Threat Stream',
    detail: 'Malicious ingress localized by GATv2 and halted by timed drop rule.',
    x: '82%',
    y: '41%',
    tone: 'red' as const,
  },
  {
    id: 'edge',
    label: 'Verified Switch Segment',
    detail: 'IP–MAC–port verified hosts streaming clean baseline traffic.',
    x: '24%',
    y: '62%',
    tone: 'green' as const,
  },
];

const Resilient3DImage: React.FC<{
  src: string;
  alt: string;
  className?: string;
}> = ({ src, alt, className = '' }) => {
  const [failed, setFailed] = useState(false);

  if (failed) {
    return (
      <div
        className={`flex flex-col items-center justify-center bg-gradient-to-br from-[#061811] via-[#0A0A0A] to-[#16060A] p-6 text-center ${className}`}
      >
        <Layers className="h-9 w-9 text-[#12A06F]" />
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
  const rotateX = useSpring(useTransform(mouseY, [-0.5, 0.5], [7, -7]), {
    stiffness: 180,
    damping: 22,
  });
  const rotateY = useSpring(useTransform(mouseX, [-0.5, 0.5], [-8, 8]), {
    stiffness: 180,
    damping: 22,
  });

  const [activeHotspot, setActiveHotspot] = useState<string>('controller');

  // Auto-playing video-style 3D visual walkthrough
  const [chapterIdx, setChapterIdx] = useState(0);
  const [isPlaying, setIsPlaying] = useState(true);
  const [progress, setProgress] = useState(0);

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

  // Video-style autoplay timer for 3D visual walkthrough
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
    }, 110);
    return () => window.clearInterval(tick);
  }, [isPlaying]);

  const handleSelectChapter = (idx: number) => {
    setChapterIdx(idx);
    setProgress(0);
  };

  const handleHeroMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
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
  const selectedHotspotObj =
    HERO_HOTSPOTS.find((h) => h.id === activeHotspot) ?? HERO_HOTSPOTS[0];

  return (
    <div className="min-h-screen bg-black text-white">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-40 border-b border-[#1F1F1F] bg-black/90 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-[1320px] items-center justify-between gap-8 px-6">
          {/* Zone 1: Single-line wordmark */}
          <a
            href="#top"
            className="text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0"
          >
            TopoGuard-SDN
          </a>

          {/* Zone 2: 4 clean single-line text navigation links */}
          <nav
            className="hidden md:flex items-center gap-7 text-sm font-medium text-[#B5B5B5]"
            aria-label="Home navigation"
          >
            <a
              href="#walkthrough"
              className="transition-colors hover:text-white whitespace-nowrap shrink-0"
            >
              3D Walkthrough
            </a>
            <a
              href="#capabilities"
              className="transition-colors hover:text-white whitespace-nowrap shrink-0"
            >
              Capabilities
            </a>
            <a
              href="#architecture"
              className="transition-colors hover:text-white whitespace-nowrap shrink-0"
            >
              Architecture
            </a>
            <a
              href="#access"
              className="transition-colors hover:text-white whitespace-nowrap shrink-0"
            >
              Operator Access
            </a>
          </nav>

          {/* Zone 3: 1 primary CTA */}
          <div className="shrink-0">
            <button
              type="button"
              onClick={scrollToAuth}
              className="inline-flex items-center gap-2 rounded-xl border border-[#12A06F] bg-[#0B6E4F] px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#12A06F] whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#12A06F]"
            >
              {session ? 'Open SOC Console' : 'Operator Sign In'}
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </header>

      <main id="top">
        {/* Hero Section: Asymmetric Split + Interactive 3D Stage */}
        <section className="mx-auto max-w-[1320px] px-6 pt-12 pb-16 lg:pt-16 lg:pb-20">
          <div className="grid grid-cols-1 gap-10 lg:grid-cols-12 lg:items-stretch">
            {/* Left Copy Column */}
            <div className="lg:col-span-5 flex flex-col justify-between space-y-8">
              <div className="space-y-5">
                <p className="text-xs font-medium text-[#12A06F]">
                  Topology-Aware Graph Neural Network Security · OpenFlow 1.3
                </p>

                <h1 className="text-4xl font-bold tracking-tight text-white sm:text-5xl leading-[1.12] [text-wrap:balance]">
                  See Every SDN Flow, Pinpoint Attacks in 3D, Mitigate Safely
                </h1>

                <p className="max-w-xl text-base leading-relaxed text-[#B5B5B5]">
                  TopoGuard-SDN combines dynamic PyTorch Geometric graph attention, IP–MAC–port trust scoring, and approval-gated Ryu mitigation so security operators can detect DDoS, explain every alert, and isolate threats without blind automation.
                </p>

                <div className="flex flex-wrap items-center gap-3 pt-2">
                  <button
                    type="button"
                    onClick={scrollToAuth}
                    className="inline-flex items-center gap-2 rounded-xl border border-[#12A06F] bg-[#0B6E4F] px-5 py-3 text-sm font-semibold text-white transition-colors hover:bg-[#12A06F] glow-green whitespace-nowrap shrink-0"
                  >
                    <Lock className="h-4 w-4" />
                    {session ? 'Enter Live Dashboard' : 'Sign In with JWT'}
                  </button>
                  <a
                    href="#walkthrough"
                    className="inline-flex items-center gap-2 rounded-xl border border-[#262626] bg-[#0A0A0A] px-5 py-3 text-sm font-semibold text-white transition-colors hover:border-[#12A06F] whitespace-nowrap shrink-0"
                  >
                    <Play className="h-4 w-4 text-[#12A06F]" />
                    Watch 3D Walkthrough
                  </a>
                </div>
              </div>

              {/* Quiet unboxed academic metadata */}
              <div className="border-t border-[#1F1F1F] pt-5 text-xs text-[#B5B5B5] flex flex-wrap items-center gap-x-2.5 gap-y-1">
                <span>Kathir College of Engineering</span>
                <span aria-hidden="true">·</span>
                <span>Computer &amp; Communication Engineering</span>
                <span aria-hidden="true">·</span>
                <span className="text-white">Guided by Mrs. Aarthi P</span>
              </div>
            </div>

            {/* Right Interactive 3D Perspective Stage */}
            <div className="lg:col-span-7 flex flex-col">
              <div
                onMouseMove={handleHeroMouseMove}
                onMouseLeave={handleHeroMouseLeave}
                style={{ perspective: 1100 }}
                className="relative flex-1 min-h-[340px] lg:min-h-[430px] rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] overflow-hidden"
              >
                <motion.div
                  style={{ rotateX, rotateY, transformStyle: 'preserve-3d' }}
                  className="relative h-full w-full"
                >
                  <Resilient3DImage
                    src="/src/assets/images/hero_sdn_3d_network_1797618545368.jpg"
                    alt="3D isometric Software-Defined Network topology showing Ryu controller core, emerald switch links, and an isolated red threat stream"
                    className="h-full w-full object-cover"
                  />

                  {/* Subtle Contrast Scrim */}
                  <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black/85 via-black/15 to-transparent" />

                  {/* Interactive 3D Hotspots */}
                  {HERO_HOTSPOTS.map((spot) => {
                    const isSelected = spot.id === activeHotspot;
                    const isRed = spot.tone === 'red';
                    return (
                      <button
                        key={spot.id}
                        type="button"
                        onClick={() => setActiveHotspot(spot.id)}
                        style={{ left: spot.x, top: spot.y }}
                        aria-label={`Inspect ${spot.label}`}
                        className={`absolute -translate-x-1/2 -translate-y-1/2 flex h-7 w-7 items-center justify-center rounded-full border transition-transform duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white ${
                          isRed
                            ? isSelected
                              ? 'scale-115 border-white bg-[#E0203F] glow-red'
                              : 'border-[#E0203F] bg-[#B01030]/80 hover:scale-110'
                            : isSelected
                            ? 'scale-115 border-white bg-[#12A06F] glow-green'
                            : 'border-[#12A06F] bg-[#0B6E4F]/80 hover:scale-110'
                        }`}
                      >
                        <span className="h-2 w-2 rounded-full bg-white" />
                      </button>
                    );
                  })}

                  {/* Bottom Interactive Readout Strip */}
                  <div className="absolute inset-x-4 bottom-4 flex flex-col gap-2 rounded-xl border border-[#262626] bg-black/85 px-4 py-3 backdrop-blur-md sm:flex-row sm:items-center sm:justify-between">
                    <div>
                      <p
                        className={`text-xs font-semibold ${
                          selectedHotspotObj.tone === 'red'
                            ? 'text-[#E0203F]'
                            : 'text-[#12A06F]'
                        }`}
                      >
                        {selectedHotspotObj.label}
                      </p>
                      <p className="mt-0.5 text-xs text-[#B5B5B5]">
                        {selectedHotspotObj.detail}
                      </p>
                    </div>
                    <span className="font-mono text-[11px] text-[#B5B5B5] whitespace-nowrap shrink-0">
                      Move cursor to tilt 3D view
                    </span>
                  </div>
                </motion.div>
              </div>
            </div>
          </div>

          {/* 4-Column Full-Width Highlight Strip */}
          <div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
              <p className="text-xs text-[#B5B5B5]">Detection Architecture</p>
              <p className="mt-1.5 font-mono text-lg font-bold text-white">
                2-Layer GATv2
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                Edge-attributed graph attention across switches and hosts
              </p>
            </div>
            <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
              <p className="text-xs text-[#B5B5B5]">Source Attribution</p>
              <p className="mt-1.5 font-mono text-lg font-bold text-[#12A06F]">
                Top-1 / Top-3 Rank
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                Gradient saliency traces origin hosts and attack paths
              </p>
            </div>
            <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
              <p className="text-xs text-[#B5B5B5]">Spoofing Guard</p>
              <p className="mt-1.5 font-mono text-lg font-bold text-white">
                IP–MAC–Port Trust
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                Down-weights forged identities before aggregation
              </p>
            </div>
            <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
              <p className="text-xs text-[#B5B5B5]">Mitigation Control</p>
              <p className="mt-1.5 font-mono text-lg font-bold text-[#E0203F]">
                JWT + Approval Gate
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                Timed Ryu OpenFlow rules with closed-loop verification
              </p>
            </div>
          </div>
        </section>

        {/* Interactive 3D Video-Style Walkthrough */}
        <section
          id="walkthrough"
          className="border-t border-[#1F1F1F] bg-[#050505] py-16"
        >
          <div className="mx-auto max-w-[1320px] px-6">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
              <div>
                <p className="text-xs font-medium text-[#12A06F]">
                  Interactive Visual Walkthrough
                </p>
                <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-white sm:text-3xl [text-wrap:balance]">
                  How TopoGuard-SDN Defends a Network in Four Stages
                </h2>
              </div>

              <button
                type="button"
                onClick={() => setIsPlaying((p) => !p)}
                className="inline-flex items-center gap-2 rounded-xl border border-[#262626] bg-[#0A0A0A] px-4 py-2 text-xs font-semibold text-white transition-colors hover:border-[#12A06F] whitespace-nowrap shrink-0 self-start sm:self-auto"
              >
                {isPlaying ? (
                  <>
                    <Pause className="h-3.5 w-3.5 text-[#12A06F]" />
                    Pause Reel
                  </>
                ) : (
                  <>
                    <Play className="h-3.5 w-3.5 text-[#12A06F]" />
                    Play Reel
                  </>
                )}
              </button>
            </div>

            <div className="mt-8 grid grid-cols-1 gap-6 lg:grid-cols-12 items-stretch">
              {/* Animated 3D Motion Frame */}
              <div className="lg:col-span-8 relative overflow-hidden rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] min-h-[340px] sm:min-h-[420px]">
                <AnimatePresence mode="wait">
                  <motion.div
                    key={currentChapter.id}
                    initial={{ opacity: 0, scale: 1.04 }}
                    animate={{ opacity: 1, scale: 1 }}
                    exit={{ opacity: 0, scale: 0.99 }}
                    transition={{ duration: 0.45, ease: [0.16, 1, 0.3, 1] }}
                    className="relative h-full w-full min-h-[340px] sm:min-h-[420px]"
                  >
                    <Resilient3DImage
                      src={currentChapter.image}
                      alt={currentChapter.title}
                      className="h-full w-full object-cover"
                    />
                    <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-black via-black/40 to-transparent" />

                    {/* Animated Motion Scrubber Overlay */}
                    <div className="absolute inset-x-0 bottom-0 p-6">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div>
                          <p className="font-mono text-xs text-[#12A06F]">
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
                                ? 'text-[#E0203F]'
                                : 'text-[#12A06F]'
                            }`}
                          >
                            {currentChapter.metricValue}
                          </p>
                        </div>
                      </div>

                      <p className="mt-2.5 max-w-2xl text-sm leading-relaxed text-[#B5B5B5]">
                        {currentChapter.description}
                      </p>

                      {/* Progress Bar */}
                      <div className="mt-4 h-1 w-full overflow-hidden rounded-full bg-[#202020]">
                        <div
                          className="h-full transition-all duration-100"
                          style={{
                            width: `${progress}%`,
                            backgroundColor:
                              currentChapter.accent === 'red' ? '#E0203F' : '#12A06F',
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
                      className={`flex-1 rounded-2xl border p-4 text-left transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#12A06F] ${
                        active
                          ? chap.accent === 'red'
                            ? 'border-[#E0203F] bg-[#140609] glow-red'
                            : 'border-[#12A06F] bg-[#071912] glow-green'
                          : 'border-[#1F1F1F] bg-[#0A0A0A] hover:border-[#333333]'
                      }`}
                    >
                      <div className="flex items-center justify-between text-xs font-mono">
                        <span
                          className={
                            active
                              ? chap.accent === 'red'
                                ? 'text-[#E0203F] font-bold'
                                : 'text-[#12A06F] font-bold'
                              : 'text-[#B5B5B5]'
                          }
                        >
                          {chap.index}. {chap.subtitle}
                        </span>
                        <span className="text-[#B5B5B5]">{active ? 'Active' : ''}</span>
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

        {/* 3D Capabilities Showcase */}
        <section id="capabilities" className="mx-auto max-w-[1320px] px-6 py-16">
          <div className="max-w-2xl">
            <p className="text-xs font-medium text-[#12A06F]">Core Visual Modules</p>
            <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-white sm:text-3xl [text-wrap:balance]">
              Built for Explainable, Human-Approved SDN Security
            </h2>
          </div>

          <div className="mt-8 grid grid-cols-1 gap-6 md:grid-cols-3">
            {VISUAL_CHAPTERS.slice(1).map((item) => (
              <div
                key={item.id}
                className="overflow-hidden rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] flex flex-col"
              >
                <div className="aspect-[4/3] w-full overflow-hidden border-b border-[#1F1F1F]">
                  <Resilient3DImage
                    src={item.image}
                    alt={item.title}
                    className="h-full w-full object-cover transition-transform duration-300 hover:scale-105"
                  />
                </div>
                <div className="p-5 flex-1 flex flex-col justify-between">
                  <div>
                    <p className="text-xs font-medium text-[#12A06F]">{item.subtitle}</p>
                    <h3 className="mt-1.5 text-base font-semibold text-white">
                      {item.title}
                    </h3>
                    <p className="mt-2 text-xs leading-relaxed text-[#B5B5B5]">
                      {item.description}
                    </p>
                  </div>
                  <p className="mt-4 pt-3 border-t border-[#1A1A1A] font-mono text-xs text-white">
                    {item.metricLabel}:{' '}
                    <span
                      className={
                        item.accent === 'red' ? 'text-[#E0203F]' : 'text-[#12A06F]'
                      }
                    >
                      {item.metricValue}
                    </span>
                  </p>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Architecture Summary + JWT Operator Login Split */}
        <section
          id="access"
          ref={authSectionRef}
          className="border-t border-[#1F1F1F] bg-[#050505] py-16"
        >
          <div className="mx-auto max-w-[1320px] px-6">
            <div className="grid grid-cols-1 gap-10 lg:grid-cols-12 items-start">
              {/* Left: Architecture & JWT Flow Explanation */}
              <div id="architecture" className="lg:col-span-6 space-y-6">
                <div>
                  <p className="text-xs font-medium text-[#12A06F]">
                    JWT-Protected Operator Console
                  </p>
                  <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-white sm:text-3xl [text-wrap:balance]">
                    Authenticate to Access Live SOC Monitoring &amp; Mitigation
                  </h2>
                  <p className="mt-3 text-sm leading-relaxed text-[#B5B5B5]">
                    Mitigation actions modify OpenFlow tables on SDN switches. TopoGuard-SDN protects the SOC console with server-signed HS256 JSON Web Tokens (JWT) verified via <code className="text-white">Authorization: Bearer</code> headers kept strictly in memory.
                  </p>
                </div>

                <div className="space-y-3 border-t border-[#1F1F1F] pt-5 text-sm">
                  <div className="flex items-start gap-3">
                    <ShieldCheck className="mt-0.5 h-4 w-4 text-[#12A06F] shrink-0" />
                    <div>
                      <p className="font-semibold text-white">Server-Verified HS256 JWT Sessions</p>
                      <p className="text-xs text-[#B5B5B5]">
                        Signed with server-side secret, time-bounded expiry, and instant token revocation on Sign Out.
                      </p>
                    </div>
                  </div>
                  <div className="flex items-start gap-3">
                    <KeyRound className="mt-0.5 h-4 w-4 text-[#12A06F] shrink-0" />
                    <div>
                      <p className="font-semibold text-white">Salted Scrypt Password Verification</p>
                      <p className="text-xs text-[#B5B5B5]">
                        First-run credentials are hashed on the server with scrypt, or overridden anytime via environment secrets.
                      </p>
                    </div>
                  </div>
                  <div className="flex items-start gap-3">
                    <Sparkles className="mt-0.5 h-4 w-4 text-[#12A06F] shrink-0" />
                    <div>
                      <p className="font-semibold text-white">Full 9-Module SOC Workspace Inside</p>
                      <p className="text-xs text-[#B5B5B5]">
                        Interactive Topology Graph, GNN Detection, Localization, Explainable Alerts, Robustness Self-Test, Mitigation Center, and PDF/JSON Reports.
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
                        <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#12A06F] bg-[#0B6E4F]/20 text-[#12A06F]">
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
                        className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-[#12A06F] bg-[#0B6E4F] px-5 py-3 text-sm font-semibold text-white transition-colors hover:bg-[#12A06F]"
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
                            ? 'First-Run Operator Setup'
                            : 'Operator Sign In (JWT)'}
                        </h3>
                        <p className="mt-1 text-xs text-[#B5B5B5]">
                          {authStatus?.needsSetup
                            ? 'No server admin password is set yet. Create your operator credentials below to issue your first signed JWT session.'
                            : 'Enter your operator credentials to receive a server-verified JWT Bearer session.'}
                        </p>
                      </div>

                      {authError && (
                        <div
                          role="alert"
                          className="rounded-xl border border-[#E0203F] bg-[#16060A] px-4 py-3 text-xs text-white"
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
                          onChange={(e) => setUsername(e.target.value)}
                          placeholder="admin"
                          className="h-11 w-full rounded-xl border border-[#262626] bg-[#111111] px-3.5 text-sm text-white placeholder-[#666666] focus:border-[#12A06F] focus:outline-none"
                        />
                      </div>

                      <div className="space-y-1.5">
                        <label
                          htmlFor="login-password"
                          className="block text-xs font-medium text-[#B5B5B5]"
                        >
                          {authStatus?.needsSetup ? 'Create Operator Password' : 'Password'}
                        </label>
                        <div className="relative">
                          <input
                            id="login-password"
                            type={showPassword ? 'text' : 'password'}
                            required
                            minLength={6}
                            autoComplete={
                              authStatus?.needsSetup ? 'new-password' : 'current-password'
                            }
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            placeholder="Minimum 6 characters"
                            className="h-11 w-full rounded-xl border border-[#262626] bg-[#111111] pl-3.5 pr-10 text-sm text-white placeholder-[#666666] focus:border-[#12A06F] focus:outline-none"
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
                            onChange={(e) => setConfirmPassword(e.target.value)}
                            placeholder="Re-enter password"
                            className="h-11 w-full rounded-xl border border-[#262626] bg-[#111111] px-3.5 text-sm text-white placeholder-[#666666] focus:border-[#12A06F] focus:outline-none"
                          />
                        </div>
                      )}

                      <button
                        type="submit"
                        disabled={submitting}
                        className="inline-flex h-11 w-full items-center justify-center gap-2 rounded-xl border border-[#12A06F] bg-[#0B6E4F] px-5 text-sm font-semibold text-white transition-colors hover:bg-[#12A06F] disabled:opacity-60"
                      >
                        <CheckCircle2 className="h-4 w-4" />
                        {submitting
                          ? 'Verifying JWT Session...'
                          : authStatus?.needsSetup
                          ? 'Claim Admin Credentials & Enter Console'
                          : 'Sign In & Open SOC Dashboard'}
                      </button>

                      <p className="text-[11px] leading-relaxed text-[#B5B5B5]">
                        {authStatus?.needsSetup
                          ? 'First-run setup locks automatically once claimed. You can also configure ADMIN_PASSWORD and JWT_SECRET via environment secrets.'
                          : 'Session JWT is verified by Express and kept in memory only (cleared on Sign Out or page reload).'}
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
        <div className="mx-auto flex max-w-[1320px] flex-col gap-2 px-6 text-xs text-[#B5B5B5] sm:flex-row sm:items-center sm:justify-between">
          <span>
            TopoGuard-SDN · Kathir College of Engineering · Computer and Communication Engineering
          </span>
          <span>Project Guide: Mrs. Aarthi P</span>
        </div>
      </footer>
    </div>
  );
};
