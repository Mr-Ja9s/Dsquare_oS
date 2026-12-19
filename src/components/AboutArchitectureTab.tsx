import React from 'react';
import { GraduationCap, Layers, Server, Cpu } from 'lucide-react';

const ARCHITECTURE_STEPS = [
  {
    index: '01',
    title: 'Mininet Topology',
    layer: 'Data Plane Emulation',
    desc: 'Virtual OpenFlow 1.3 switches (s1–s3) and hosts (10.0.0.1–10.0.0.10) generating normal and attack traffic.',
  },
  {
    index: '02',
    title: 'Ryu Controller',
    layer: 'Control Plane',
    desc: 'Centralized SDN controller managing switch tables via OpenFlow 1.3 and exposing ryu.app.ofctl_rest.',
  },
  {
    index: '03',
    title: 'Flow Statistics',
    layer: 'Telemetry Collector',
    desc: 'Polls per-flow packet count, byte count, duration, inter-arrival timing, and switch port counters.',
  },
  {
    index: '04',
    title: 'Dynamic Graph Builder',
    layer: 'Graph Construction',
    desc: 'Encodes hosts, switches, and live flows into an edge-weighted PyTorch Geometric temporal graph.',
  },
  {
    index: '05',
    title: 'Topology-Aware GNN',
    layer: 'Robust Inference',
    desc: 'Trust-weighted Graph Attention Network with adversarial training resisting low-and-slow & spoofing evasion.',
  },
  {
    index: '06',
    title: 'Risk Score',
    layer: 'Threat Quantification',
    desc: 'Outputs calibrated 0–100 network threat severity and per-flow Normal/DDoS confidence scores.',
  },
  {
    index: '07',
    title: 'Source Localization',
    layer: 'Attribution Engine',
    desc: 'Ranks suspicious origin hosts (Top-1 / Top-3) and traces multi-hop attack paths toward the target.',
  },
  {
    index: '08',
    title: 'Explainable Alert',
    layer: 'XAI Layer',
    desc: 'Generates plain-English alerts paired with per-feature attribution weights for SOC analysts.',
  },
  {
    index: '09',
    title: 'Admin Approval',
    layer: 'Human-in-the-Loop',
    desc: 'Risk-tiered workflow (Monitor / Rate-limit / Block) requiring administrator sign-off for high-impact rules.',
  },
  {
    index: '10',
    title: 'Ryu Mitigation',
    layer: 'Automated Enforcement',
    desc: 'Pushes priority OpenFlow drop or meter-band rules via Ryu REST API to isolate malicious ingress.',
  },
  {
    index: '11',
    title: 'TopoGuard Dashboard',
    layer: 'SOC Visualization',
    desc: 'Closed-loop verification interface confirming target traffic recovery and archiving incident reports.',
  },
];

export const AboutArchitectureTab: React.FC = () => {
  return (
    <div className="space-y-6">
      {/* Architecture Diagram */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-6">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1F1F1F] pb-4">
          <div className="flex items-center gap-2.5">
            <Layers className="h-5 w-5 text-[#12A06F]" />
            <div>
              <h2 className="text-base font-semibold text-white">
                End-to-End TopoGuard-SDN System Architecture
              </h2>
              <p className="text-xs text-[#B5B5B5]">
                Closed-loop pipeline from Mininet data plane to Ryu mitigation and SOC dashboard
              </p>
            </div>
          </div>
          <span className="font-mono text-xs text-[#12A06F]">11-Stage Closed Loop</span>
        </div>

        {/* Visual Flow Chain */}
        <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {ARCHITECTURE_STEPS.map((stage, idx) => (
            <div
              key={stage.title}
              className="rounded-xl border border-[#1E1E1E] bg-[#111111] p-4 flex flex-col justify-between"
            >
              <div>
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-[#12A06F] font-semibold">
                    {stage.index}
                  </span>
                  <span className="text-[#B5B5B5]">
                    {idx < ARCHITECTURE_STEPS.length - 1 ? 'Next →' : 'Closed Loop ↺'}
                  </span>
                </div>
                <h3 className="mt-2 text-sm font-semibold text-white">
                  {stage.title}
                </h3>
                <p className="text-[11px] font-medium text-[#12A06F]">
                  {stage.layer}
                </p>
                <p className="mt-2 text-xs leading-relaxed text-[#B5B5B5]">
                  {stage.desc}
                </p>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Team & Academic Attribution + Integration Readiness */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-6 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-6">
          <div className="flex items-center gap-2.5 border-b border-[#1F1F1F] pb-4">
            <GraduationCap className="h-5 w-5 text-[#12A06F]" />
            <h2 className="text-base font-semibold text-white">
              Academic Project &amp; Guidance
            </h2>
          </div>

          <dl className="mt-4 divide-y divide-[#1A1A1A] text-sm">
            <div className="py-3">
              <dt className="text-xs text-[#B5B5B5]">Project Title</dt>
              <dd className="mt-1 font-semibold text-white">
                TopoGuard-SDN: Topology-Aware Graph Neural Network Security Dashboard for SDN DDoS Detection &amp; Closed-Loop Mitigation
              </dd>
            </div>
            <div className="py-3">
              <dt className="text-xs text-[#B5B5B5]">Institution</dt>
              <dd className="mt-1 font-semibold text-white">
                Kathir College of Engineering
              </dd>
            </div>
            <div className="py-3">
              <dt className="text-xs text-[#B5B5B5]">Department</dt>
              <dd className="mt-1 font-medium text-white">
                Computer and Communication Engineering
              </dd>
            </div>
            <div className="py-3">
              <dt className="text-xs text-[#B5B5B5]">Project Guide</dt>
              <dd className="mt-1 font-semibold text-[#12A06F]">
                Mrs. Aarthi P
              </dd>
            </div>
          </dl>
        </div>

        <div className="lg:col-span-6 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-6">
          <div className="flex items-center gap-2.5 border-b border-[#1F1F1F] pb-4">
            <Server className="h-5 w-5 text-[#12A06F]" />
            <h2 className="text-base font-semibold text-white">
              Connecting Real Ryu REST API &amp; PyTorch Geometric
            </h2>
          </div>

          <div className="mt-4 space-y-4 text-xs leading-relaxed text-[#B5B5B5]">
            <p>
              This interface currently runs in <span className="font-semibold text-white">Simulation Mode</span> using the isolated data-service module at{' '}
              <code className="text-[#12A06F]">src/services/mockSdnService.ts</code>. No real network switches or production traffic are altered.
            </p>

            <div className="rounded-xl border border-[#1E1E1E] bg-[#070707] p-3.5 font-mono text-[11px] text-white space-y-1.5">
              <div className="flex items-center gap-2 text-[#12A06F]">
                <Cpu className="h-3.5 w-3.5" />
                <span>Backend Replacement Endpoints</span>
              </div>
              <p>1. Ryu Flow Telemetry: GET /stats/flow/&lt;dpid&gt;</p>
              <p>2. Ryu Topology Discovery: GET /v1.0/topology/switches &amp; /links</p>
              <p>3. PyG GNN Inference: POST /api/v1/gnn/infer</p>
              <p>4. Ryu Mitigation Rule: POST /stats/flowentry/add &amp; /delete</p>
            </div>

            <p>
              See the detailed developer README comment block at the top of{' '}
              <code className="text-white">src/services/mockSdnService.ts</code> for payload schemas and WebSocket streaming notes.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
