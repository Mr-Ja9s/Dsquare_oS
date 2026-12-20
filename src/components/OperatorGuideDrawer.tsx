import React, { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  ArrowRight,
  BookOpen,
  CheckCircle2,
  Circle,
  Compass,
  Layers,
  X,
} from 'lucide-react';
import { SimulationSnapshot, TabId } from '../types/sdn';

interface OperatorGuideDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  activeTab: TabId;
  snapshot: SimulationSnapshot;
  onNavigate: (tab: TabId) => void;
}

interface TabHelpContent {
  title: string;
  summary: string;
  whatToCheck: string[];
  nextStepLabel: string;
  nextTab: TabId;
}

const TAB_HELP: Record<TabId, TabHelpContent> = {
  overview: {
    title: 'Overview — Live Network Health',
    summary:
      'Your command summary showing overall network safety, real-time traffic volume, risk score, and the most recent alerts in one view.',
    whatToCheck: [
      'Watch the Risk Score gauge: below 35 is healthy metallic green; above 50 signals an active metallic red threat.',
      'Use the scenario buttons to safely simulate DDoS, Low-and-Slow, or Spoofing traffic.',
      'Click any recent alert to jump straight into its plain-English explanation.',
    ],
    nextStepLabel: 'Open Network Topology',
    nextTab: 'topology',
  },
  topology: {
    title: 'Network Topology — Visual SDN Map',
    summary:
      'Interactive map of the Ryu controller (hexagon), OpenFlow switches (squares), and endpoint hosts (circles). Line thickness reflects live traffic volume.',
    whatToCheck: [
      'Click any node on the map to inspect its IP, MAC address, switch port, trust score, and risk contribution.',
      'During an attack, malicious ingress hosts and paths pulse metallic red toward the victim host.',
      'Use Reset anytime to clear active alerts and restore clean green baseline links.',
    ],
    nextStepLabel: 'Inspect GNN Detection',
    nextTab: 'gnn',
  },
  gnn: {
    title: 'GNN Detection — Graph Model Pipeline',
    summary:
      'Shows how raw OpenFlow flow records become a PyTorch Geometric graph and compares our Topology-Aware GNN against classical baselines.',
    whatToCheck: [
      'Review per-flow predictions (Normal vs DDoS) with calibrated confidence scores.',
      'Compare Accuracy, F1, False Positive Rate, and Latency across Random Forest, XGBoost, GCN, and TopoGuard GNN.',
      'Inspect the Confusion Matrix and ROC curve (marked clearly as simulated demo values).',
    ],
    nextStepLabel: 'Pinpoint Attack Sources',
    nextTab: 'localization',
  },
  localization: {
    title: 'Source Localization — Origin Attribution',
    summary:
      'Ranks the most suspicious source hosts (Top-1 and Top-3) and highlights the exact multi-hop path reaching the target server.',
    whatToCheck: [
      'Look at the Top-1 Suspicious Source bar to identify which endpoint is driving the highest risk contribution.',
      'Verify the identified target host before applying any rate-limit or block rule.',
      'Use the attack path summary to see which switch ports carry the malicious flows.',
    ],
    nextStepLabel: 'Read Explainable Alerts',
    nextTab: 'alerts',
  },
  alerts: {
    title: 'Explainable Alerts — Plain-English Evidence',
    summary:
      'Translates neural network detections into human-readable incident explanations backed by per-feature attribution weights.',
    whatToCheck: [
      'Read the plain-English summary for each alert to understand exact packet bursts and behavioral triggers.',
      'Check the feature importance bars (Packets/sec, SYN Ratio, Port Fan-out, Trust Drop) to confirm why the model flagged it.',
      'Proceed directly to Mitigation Center once you are confident the alert is real.',
    ],
    nextStepLabel: 'Check Robustness & Trust',
    nextTab: 'robustness',
  },
  robustness: {
    title: 'Robustness & Trust — Anti-Evasion Guard',
    summary:
      'Audits IP–MAC–switch-port hardware consistency and lets you run adversarial self-tests for spoofing and low-and-slow evasion.',
    whatToCheck: [
      'Watch host Trust Scores: verified bindings stay near 100% (green); spoofed identities drop sharply (red).',
      'Run the built-in evasion self-test to compare plain GCN vs Robust Topology-Aware GNN resilience.',
      'Notice how low-trust nodes are down-weighted during graph message passing.',
    ],
    nextStepLabel: 'Open Mitigation Center',
    nextTab: 'mitigation',
  },
  mitigation: {
    title: 'Mitigation Center — Approval-Gated Defense',
    summary:
      'Human-in-the-loop control desk for reviewing and approving OpenFlow Monitor, Rate-Limit, or Block recommendations.',
    whatToCheck: [
      'Review each pending proposal, adjust the chosen action if needed, and click Approve or Reject.',
      'Protected targets and controller links are whitelisted so critical infrastructure cannot be blocked.',
      'Watch the closed-loop lifecycle move from Mitigating to Verified as traffic returns to baseline.',
    ],
    nextStepLabel: 'Export Incident Reports',
    nextTab: 'reports',
  },
  reports: {
    title: 'Reports — Audit & Export Center',
    summary:
      'Generates clean incident summaries, JSON telemetry bundles, and printable PDF reports for compliance and post-incident review.',
    whatToCheck: [
      'Review the executive timeline of detected attacks and operator mitigation decisions.',
      'Download structured JSON data for offline analysis or print a high-contrast PDF summary.',
    ],
    nextStepLabel: 'Review System Architecture',
    nextTab: 'about',
  },
  about: {
    title: 'About / Architecture — Real Backend Map',
    summary:
      'Explains the 11-stage closed-loop architecture and lists the exact Ryu REST API and PyTorch Geometric endpoints for connecting live hardware.',
    whatToCheck: [
      'Follow stages 01 through 11 to see how Mininet, Ryu, PyG, and this SOC dashboard connect.',
      'Use the endpoint reference whenever switching from Simulation Mode to a live FastAPI + Ryu deployment.',
    ],
    nextStepLabel: 'Return to Overview',
    nextTab: 'overview',
  },
};

const GLOSSARY = [
  {
    term: 'SDN (Software-Defined Networking)',
    meaning:
      'Separates the network brain (Ryu controller) from switches so traffic policies can be observed and updated centrally in seconds.',
  },
  {
    term: 'OpenFlow 1.3',
    meaning:
      'The protocol switches use to stream live flow counters to the controller and receive drop or rate-limit rules.',
  },
  {
    term: 'GATv2 (Graph Attention Network)',
    meaning:
      'A graph neural network that weighs both traffic statistics and how hosts connect to switches to spot coordinated attacks.',
  },
  {
    term: 'IP–MAC–Port Trust Score',
    meaning:
      'A 0–100 identity score checking whether a host IP matches its known hardware MAC address and physical switch port.',
  },
  {
    term: 'Closed-Loop Mitigation',
    meaning:
      'After an operator approves a rule, TopoGuard keeps watching the target host to confirm traffic actually returns to normal.',
  },
];

export const OperatorGuideDrawer: React.FC<OperatorGuideDrawerProps> = ({
  isOpen,
  onClose,
  activeTab,
  snapshot,
  onNavigate,
}) => {
  const [section, setSection] = useState<'context' | 'drill' | 'legend'>('context');

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  const help = TAB_HELP[activeTab] ?? TAB_HELP.overview;

  const hasSimulatedAttack =
    snapshot.attackMode !== 'normal' || snapshot.alerts.length > 0;
  const hasMitigated =
    snapshot.lifecycleState === 'Mitigating' ||
    snapshot.lifecycleState === 'Verified' ||
    snapshot.mitigations.some(
      (m) =>
        m.status === 'Approved' ||
        m.status === 'Executed' ||
        m.status === 'Verified'
    );
  const hasVerified = snapshot.lifecycleState === 'Verified';

  const drillSteps: {
    id: string;
    title: string;
    detail: string;
    tab: TabId;
    completed: boolean;
  }[] = [
    {
      id: 'd1',
      title: 'Inspect Live Baseline Metrics',
      detail: 'View active flows, packets/sec, and risk gauge on Overview.',
      tab: 'overview',
      completed: true,
    },
    {
      id: 'd2',
      title: 'Explore the SDN Topology Map',
      detail: 'Click a green host or switch to inspect its IP, MAC, and trust score.',
      tab: 'topology',
      completed: activeTab === 'topology' || hasSimulatedAttack,
    },
    {
      id: 'd3',
      title: 'Launch a Safe Attack Simulation',
      detail: 'Trigger DDoS, Low-and-Slow, or Spoofing from Overview or Topology.',
      tab: 'topology',
      completed: hasSimulatedAttack,
    },
    {
      id: 'd4',
      title: 'Inspect Explainable Alert & Source Rank',
      detail: 'Confirm the Top-1 suspicious host and plain-English trigger evidence.',
      tab: 'alerts',
      completed:
        hasMitigated ||
        (hasSimulatedAttack &&
          (activeTab === 'alerts' || activeTab === 'localization')),
    },
    {
      id: 'd5',
      title: 'Approve Mitigation & Verify Recovery',
      detail: 'Approve a Ryu OpenFlow rule in Mitigation Center and watch it verify.',
      tab: 'mitigation',
      completed: hasVerified || hasMitigated,
    },
  ];

  const completedCount = drillSteps.filter((s) => s.completed).length;

  return (
    <AnimatePresence>
      {isOpen && (
        <div className="fixed inset-0 z-50 flex justify-end no-print">
          {/* Backdrop */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="fixed inset-0 bg-black/75 backdrop-blur-sm"
          />

          {/* Slide-Over Panel */}
          <motion.aside
            role="dialog"
            aria-modal="true"
            aria-label="Operator Quick Guide"
            initial={{ x: 420 }}
            animate={{ x: 0 }}
            exit={{ x: 420 }}
            transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
            className="relative z-10 flex h-full w-full max-w-md flex-col border-l border-[#1F1F1F] bg-[#080808] text-white"
          >
            {/* Header */}
            <div className="flex items-center justify-between border-b border-[#1F1F1F] px-5 py-4">
              <div className="flex items-center gap-2.5">
                <BookOpen className="h-4 w-4 text-[#3BB78F]" />
                <div>
                  <h2 className="text-sm font-semibold text-white">
                    Operator Quick Guide
                  </h2>
                  <p className="text-[11px] text-[#B5B5B5]">
                    Plain-English help &amp; interactive defense drill
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close guide"
                className="rounded-lg p-1.5 text-[#B5B5B5] hover:bg-[#141414] hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Segmented Mode Switcher */}
            <div className="border-b border-[#1F1F1F] px-5 py-3">
              <div className="grid grid-cols-3 gap-1 rounded-xl border border-[#1F1F1F] bg-[#0E0E0E] p-1">
                <button
                  type="button"
                  onClick={() => setSection('context')}
                  className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                    section === 'context'
                      ? 'bg-[#145943]/35 text-white border border-[#3BB78F]/60'
                      : 'text-[#B5B5B5] hover:text-white border border-transparent'
                  }`}
                >
                  This Screen
                </button>
                <button
                  type="button"
                  onClick={() => setSection('drill')}
                  className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                    section === 'drill'
                      ? 'bg-[#145943]/35 text-white border border-[#3BB78F]/60'
                      : 'text-[#B5B5B5] hover:text-white border border-transparent'
                  }`}
                >
                  5-Step Drill ({completedCount}/5)
                </button>
                <button
                  type="button"
                  onClick={() => setSection('legend')}
                  className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                    section === 'legend'
                      ? 'bg-[#145943]/35 text-white border border-[#3BB78F]/60'
                      : 'text-[#B5B5B5] hover:text-white border border-transparent'
                  }`}
                >
                  Legend
                </button>
              </div>
            </div>

            {/* Body */}
            <div className="flex-1 overflow-y-auto px-5 py-5 space-y-5">
              {section === 'context' && (
                <>
                  <div className="rounded-2xl border border-[#1F1F1F] bg-[#0E0E0E] p-4 space-y-2.5">
                    <div className="flex items-center gap-2 text-xs font-medium text-[#3BB78F]">
                      <Compass className="h-3.5 w-3.5" />
                      <span>Currently Viewing</span>
                    </div>
                    <h3 className="text-base font-semibold text-white">
                      {help.title}
                    </h3>
                    <p className="text-xs leading-relaxed text-[#B5B5B5]">
                      {help.summary}
                    </p>
                  </div>

                  <div className="space-y-3">
                    <p className="text-xs font-semibold text-white">
                      What to Look For Here
                    </p>
                    <ul className="space-y-2.5">
                      {help.whatToCheck.map((point, idx) => (
                        <li
                          key={idx}
                          className="flex items-start gap-3 rounded-xl border border-[#1A1A1A] bg-[#0C0C0C] p-3.5 text-xs leading-relaxed text-[#E0E0E0]"
                        >
                          <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-[#2C2C2C] bg-[#141414] font-mono text-[10px] font-semibold text-[#3BB78F]">
                            {idx + 1}
                          </span>
                          <span>{point}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="pt-2">
                    <button
                      type="button"
                      onClick={() => {
                        onNavigate(help.nextTab);
                        onClose();
                      }}
                      className="metallic-green-btn inline-flex w-full items-center justify-center gap-2 rounded-xl border border-[#3BB78F]/80 px-4 py-2.5 text-xs font-semibold text-white transition-all"
                    >
                      {help.nextStepLabel}
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </>
              )}

              {section === 'drill' && (
                <div className="space-y-4">
                  <div className="rounded-xl border border-[#1F1F1F] bg-[#0E0E0E] p-4">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-white">
                        Interactive Defense Drill Progress
                      </span>
                      <span className="font-mono font-semibold text-[#3BB78F] tabular-nums">
                        {completedCount} / 5 Done
                      </span>
                    </div>
                    <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-[#1F1F1F]">
                      <div
                        className="h-full bg-[#3BB78F] transition-all duration-300"
                        style={{ width: `${(completedCount / 5) * 100}%` }}
                      />
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    {drillSteps.map((step) => (
                      <div
                        key={step.id}
                        className={`rounded-xl border p-3.5 transition-colors ${
                          step.completed
                            ? 'border-[#145943] bg-[#0A1813]'
                            : 'border-[#1F1F1F] bg-[#0C0C0C]'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="flex items-start gap-2.5">
                            {step.completed ? (
                              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#3BB78F]" />
                            ) : (
                              <Circle className="mt-0.5 h-4 w-4 shrink-0 text-[#555555]" />
                            )}
                            <div>
                              <p className="text-xs font-semibold text-white">
                                {step.title}
                              </p>
                              <p className="mt-0.5 text-[11px] leading-relaxed text-[#B5B5B5]">
                                {step.detail}
                              </p>
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              onNavigate(step.tab);
                              onClose();
                            }}
                            className="rounded-lg border border-[#262626] bg-[#141414] px-2.5 py-1 text-[11px] font-semibold text-white hover:border-[#3BB78F] whitespace-nowrap shrink-0"
                          >
                            Go
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {section === 'legend' && (
                <div className="space-y-5">
                  {/* Color & Shape Key */}
                  <div className="rounded-2xl border border-[#1F1F1F] bg-[#0E0E0E] p-4 space-y-3">
                    <div className="flex items-center gap-2 text-xs font-semibold text-white">
                      <Layers className="h-3.5 w-3.5 text-[#3BB78F]" />
                      <span>Colors &amp; Topology Shapes</span>
                    </div>
                    <div className="space-y-2.5 text-xs">
                      <div className="flex items-center gap-2.5">
                        <span className="h-3 w-3 rounded-sm border border-[#7FE0BE] bg-[#145943] shrink-0" />
                        <span className="text-[#B5B5B5]">
                          <strong className="text-[#3BB78F]">Metallic Green</strong> — Healthy flow, verified host, or confirmed recovery
                        </span>
                      </div>
                      <div className="flex items-center gap-2.5">
                        <span className="h-3 w-3 rounded-sm border border-[#F28496] bg-[#8F162B] shrink-0" />
                        <span className="text-[#B5B5B5]">
                          <strong className="text-[#D93852]">Metallic Red</strong> — Attack alert, spoofing warning, or active block rule
                        </span>
                      </div>
                      <div className="grid grid-cols-3 gap-2 pt-2 border-t border-[#1F1F1F] text-[11px] text-[#B5B5B5]">
                        <div className="flex items-center gap-1.5">
                          <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
                            <polygon points="12,2 21,7 21,17 12,22 3,17 3,7" fill="#145943" stroke="#3BB78F" strokeWidth="2" />
                          </svg>
                          <span>Controller</span>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
                            <rect x="4" y="4" width="16" height="16" rx="3" fill="#145943" stroke="#3BB78F" strokeWidth="2" />
                          </svg>
                          <span>Switch</span>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
                            <circle cx="12" cy="12" r="8" fill="#145943" stroke="#3BB78F" strokeWidth="2" />
                          </svg>
                          <span>Host</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Plain-English Glossary */}
                  <div className="space-y-2.5">
                    <p className="text-xs font-semibold text-white">
                      Plain-English Terms
                    </p>
                    {GLOSSARY.map((item) => (
                      <div
                        key={item.term}
                        className="rounded-xl border border-[#1A1A1A] bg-[#0C0C0C] p-3.5"
                      >
                        <p className="text-xs font-semibold text-[#3BB78F]">
                          {item.term}
                        </p>
                        <p className="mt-1 text-xs leading-relaxed text-[#B5B5B5]">
                          {item.meaning}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  );
};
