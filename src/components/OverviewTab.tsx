import React from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from 'recharts';
import {
  AttackMode,
  SimulationSnapshot,
  SystemLifecycleState,
  TabId,
} from '../types/sdn';
import {
  ShieldAlert,
  ShieldCheck,
  ArrowRight,
  Radio,
  RotateCcw,
} from 'lucide-react';

interface OverviewTabProps {
  snapshot: SimulationSnapshot;
  onLaunchAttack: (mode: AttackMode) => void;
  onReset: () => void;
  onNavigate: (tab: TabId) => void;
}

const LIFECYCLE_STEPS: SystemLifecycleState[] = [
  'Normal',
  'Attack Detected',
  'Awaiting Approval',
  'Mitigating',
  'Verified',
];

const RiskGauge: React.FC<{ score: number; state: SystemLifecycleState }> = ({
  score,
  state,
}) => {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 84;
  const circumference = Math.PI * radius;
  const dashOffset = circumference * (1 - clamped / 100);
  const isDanger = clamped >= 50;
  const strokeColor = isDanger ? '#D93852' : '#3BB78F';

  return (
    <div className="flex flex-col items-center justify-center pt-2">
      <svg viewBox="0 0 220 128" className="w-full max-w-[260px]" aria-label={`Attack risk score ${clamped} out of 100`}>
        {/* Background Arc */}
        <path
          d="M 26 110 A 84 84 0 0 1 194 110"
          fill="none"
          stroke="#1A1A1A"
          strokeWidth="14"
          strokeLinecap="round"
        />
        {/* Active Arc */}
        <path
          d="M 26 110 A 84 84 0 0 1 194 110"
          fill="none"
          stroke={strokeColor}
          strokeWidth="14"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          className="transition-all duration-500"
        />
        <text
          x="110"
          y="92"
          textAnchor="middle"
          fill="#FFFFFF"
          fontSize="36"
          fontWeight="700"
          fontFamily="JetBrains Mono, monospace"
        >
          {clamped}
        </text>
        <text
          x="110"
          y="112"
          textAnchor="middle"
          fill="#B5B5B5"
          fontSize="11"
          fontFamily="Plus Jakarta Sans, sans-serif"
        >
          GNN Risk Score (0–100)
        </text>
      </svg>

      <div className="mt-3 flex w-full items-center justify-between border-t border-[#1F1F1F] pt-3 text-xs">
        <span className="text-[#B5B5B5]">Lifecycle State</span>
        <span
          className={`font-semibold ${
            state === 'Normal' || state === 'Verified'
              ? 'text-[#3BB78F]'
              : 'text-[#D93852]'
          }`}
        >
          {state}
        </span>
      </div>
    </div>
  );
};

export const OverviewTab: React.FC<OverviewTabProps> = ({
  snapshot,
  onLaunchAttack,
  onReset,
  onNavigate,
}) => {
  const activeHosts = snapshot.hosts.filter((h) => h.status !== 'blocked').length;
  const blockedHosts = snapshot.hosts.filter((h) => h.status === 'blocked').length;
  const isUnderAttack = snapshot.riskScore >= 50;

  const kpis = [
    {
      label: 'Total Flows',
      value: snapshot.totalFlows.toLocaleString(),
      sub: 'OpenFlow 1.3 active entries',
      danger: false,
    },
    {
      label: 'Packets / Sec',
      value: snapshot.packetsPerSec.toLocaleString(),
      sub: `${(snapshot.bytesPerSec / 1024 / 1024).toFixed(2)} MB/s aggregate`,
      danger: snapshot.packetsPerSec > 2600,
    },
    {
      label: 'Active Hosts',
      value: `${activeHosts} / ${snapshot.hosts.length}`,
      sub: '10.0.0.1 – 10.0.0.10 subnet',
      danger: false,
    },
    {
      label: 'Attack Risk Score',
      value: `${snapshot.riskScore} / 100`,
      sub: isUnderAttack ? 'Critical threshold exceeded' : 'Within nominal baseline',
      danger: isUnderAttack,
    },
    {
      label: 'Alerts Today',
      value: snapshot.alertsToday.toLocaleString(),
      sub: `${snapshot.alerts.filter((a) => a.status === 'Pending Approval').length} pending approval`,
      danger: snapshot.alerts.some((a) => a.status === 'Pending Approval'),
    },
    {
      label: 'Blocked Hosts',
      value: blockedHosts.toLocaleString(),
      sub: blockedHosts > 0 ? 'Isolated via Ryu drop rules' : 'Zero active drop rules',
      danger: blockedHosts > 0,
    },
  ];

  const activeStepIndex = LIFECYCLE_STEPS.indexOf(snapshot.lifecycleState);

  return (
    <div className="space-y-6">
      {/* State Machine & Quick Simulation Bar */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <div className="flex flex-col gap-5 xl:flex-row xl:items-center xl:justify-between">
          {/* State Machine Stepper */}
          <div className="space-y-2">
            <p className="text-xs font-medium text-[#B5B5B5]">
              Closed-Loop Security State Machine
            </p>
            <div className="flex flex-wrap items-center gap-2">
              {LIFECYCLE_STEPS.map((step, idx) => {
                const isCurrent = step === snapshot.lifecycleState;
                const isPast = idx < activeStepIndex;
                const isDangerStep =
                  step === 'Attack Detected' || step === 'Awaiting Approval';

                return (
                  <React.Fragment key={step}>
                    <div
                      className={`rounded-xl border px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                        isCurrent
                          ? isDangerStep
                            ? 'border-[#D93852] bg-[#8F162B]/25 text-white glow-red'
                            : 'border-[#3BB78F] bg-[#145943]/25 text-white glow-green'
                          : isPast
                          ? 'border-[#2B2B2B] bg-[#111111] text-white'
                          : 'border-[#1A1A1A] bg-[#070707] text-[#7A7A7A]'
                      }`}
                    >
                      {step}
                    </div>
                    {idx < LIFECYCLE_STEPS.length - 1 && (
                      <span className="text-[#444444]" aria-hidden="true">
                        →
                      </span>
                    )}
                  </React.Fragment>
                );
              })}
            </div>
          </div>

          {/* Quick Attack Simulation Triggers */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onLaunchAttack('ddos')}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#D93852] ${
                snapshot.attackMode === 'ddos'
                  ? 'border-[#D93852] bg-[#8F162B] text-white'
                  : 'border-[#451822] bg-[#180A0D] text-white hover:border-[#D93852]'
              }`}
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              Launch DDoS
            </button>
            <button
              type="button"
              onClick={() => onLaunchAttack('low_and_slow')}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#D93852] ${
                snapshot.attackMode === 'low_and_slow'
                  ? 'border-[#D93852] bg-[#8F162B] text-white'
                  : 'border-[#451822] bg-[#180A0D] text-white hover:border-[#D93852]'
              }`}
            >
              <Radio className="h-3.5 w-3.5" />
              Low-and-Slow
            </button>
            <button
              type="button"
              onClick={() => onLaunchAttack('spoofing')}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#D93852] ${
                snapshot.attackMode === 'spoofing'
                  ? 'border-[#D93852] bg-[#8F162B] text-white'
                  : 'border-[#451822] bg-[#180A0D] text-white hover:border-[#D93852]'
              }`}
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              Spoofing
            </button>
            <button
              type="button"
              onClick={onReset}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#262626] bg-[#111111] px-3 py-2 text-xs font-semibold text-[#B5B5B5] transition-colors hover:border-white/40 hover:text-white whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset
            </button>
          </div>
        </div>
      </div>

      {/* 6 KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        {kpis.map((kpi) => (
          <div
            key={kpi.label}
            className={`rounded-2xl border p-4 transition-colors ${
              kpi.danger
                ? 'border-[#8F162B]/70 bg-[#0F0709] glow-red'
                : 'border-[#1F1F1F] bg-[#0A0A0A]'
            }`}
          >
            <p className="text-xs font-medium text-[#B5B5B5]">{kpi.label}</p>
            <p
              className={`mt-2 font-mono text-2xl font-bold tabular-nums ${
                kpi.danger ? 'text-[#D93852]' : 'text-white'
              }`}
            >
              {kpi.value}
            </p>
            <p className="mt-1.5 text-xs text-[#B5B5B5] truncate">{kpi.sub}</p>
          </div>
        ))}
      </div>

      {/* Charts Row: Live Traffic Chart + Risk Gauge */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="xl:col-span-8 min-w-0 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">
                Live SDN Traffic Telemetry
              </h2>
              <p className="text-xs text-[#B5B5B5]">
                Simulated aggregate packets/sec and throughput (KB/s) sampled every 1.5 s
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-[#B5B5B5]">
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block h-2 w-4 rounded-sm bg-[#3BB78F]" />
                Packets / sec
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="inline-block h-2 w-4 rounded-sm bg-[#D93852]" />
                KB / sec
              </span>
            </div>
          </div>

          <div className="h-[270px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={snapshot.trafficHistory.map((d) => ({
                  ...d,
                  kbPerSec: Math.round(d.bytesPerSec / 1024),
                }))}
                margin={{ top: 8, right: 12, left: 0, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="ppsFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3BB78F" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3BB78F" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="bpsFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#D93852" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#D93852" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#181818" />
                <XAxis
                  dataKey="time"
                  stroke="#777777"
                  fontSize={11}
                  tickLine={false}
                  axisLine={{ stroke: '#1F1F1F' }}
                />
                <YAxis
                  yAxisId="left"
                  stroke="#777777"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  stroke="#777777"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#111111',
                    border: '1px solid #2A2A2A',
                    borderRadius: '12px',
                    fontSize: '12px',
                    color: '#FFFFFF',
                  }}
                />
                <Area
                  yAxisId="left"
                  type="monotone"
                  dataKey="packetsPerSec"
                  name="Packets / sec"
                  stroke="#3BB78F"
                  strokeWidth={2}
                  fill="url(#ppsFill)"
                  isAnimationActive={false}
                />
                <Area
                  yAxisId="right"
                  type="monotone"
                  dataKey="kbPerSec"
                  name="Throughput (KB/s)"
                  stroke="#D93852"
                  strokeWidth={2}
                  fill="url(#bpsFill)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Live Risk-Score Gauge */}
        <div className="xl:col-span-4 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5 flex flex-col justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">
              Live Risk-Score Gauge
            </h2>
            <p className="text-xs text-[#B5B5B5]">
              Topology-Aware GNN composite threat probability
            </p>
          </div>

          <RiskGauge
            score={snapshot.riskScore}
            state={snapshot.lifecycleState}
          />

          <div className="mt-4 flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => onNavigate('topology')}
              className="flex-1 rounded-xl border border-[#242424] bg-[#111111] px-3 py-2 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F] whitespace-nowrap shrink-0"
            >
              Inspect Topology
            </button>
            <button
              type="button"
              onClick={() => onNavigate('mitigation')}
              className={`flex-1 rounded-xl border px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                snapshot.mitigations.some((m) => m.status === 'Pending')
                  ? 'border-[#D93852] bg-[#8F162B] text-white hover:bg-[#D93852]'
                  : 'border-[#145943] bg-[#145943]/20 text-[#3BB78F] hover:bg-[#145943]/35'
              }`}
            >
              Mitigation Center
            </button>
          </div>
        </div>
      </div>

      {/* Recent Alerts Feed */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">
              Recent Alerts Feed
            </h2>
            <p className="text-xs text-[#B5B5B5]">
              Plain-English GNN security explanations generated in real time
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('alerts')}
            className="inline-flex items-center gap-1 text-xs font-semibold text-[#3BB78F] hover:underline whitespace-nowrap shrink-0"
          >
            View All Alerts
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {snapshot.alerts.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-xl border border-[#1A1A1A] bg-[#070707] py-10 text-center">
            <ShieldCheck className="h-8 w-8 text-[#3BB78F]" />
            <p className="mt-3 text-sm font-semibold text-white">
              Network Operating Normally
            </p>
            <p className="mt-1 max-w-md text-xs text-[#B5B5B5]">
              No suspicious flows or topology anomalies detected. Launch a DDoS, Low-and-Slow, or Spoofing simulation to observe live GNN alert generation.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-[#1A1A1A]">
            {snapshot.alerts.slice(0, 5).map((alert) => (
              <div
                key={alert.id}
                className="flex flex-col gap-3 py-3.5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span
                      className={`rounded-md border px-2 py-0.5 font-semibold ${
                        alert.severity === 'Critical'
                          ? 'border-[#D93852] bg-[#8F162B]/25 text-[#D93852]'
                          : alert.severity === 'High'
                          ? 'border-[#8F162B] bg-[#200B10] text-[#D93852]'
                          : 'border-[#333333] bg-[#161616] text-white'
                      }`}
                    >
                      {alert.severity}
                    </span>
                    <span className="font-semibold text-white">{alert.attackType}</span>
                    <span className="text-[#666666]">·</span>
                    <span className="font-mono tabular-nums text-[#B5B5B5]">
                      {alert.timestamp}
                    </span>
                    <span className="text-[#666666]">·</span>
                    <span className="font-mono text-[#B5B5B5]">
                      Status: {alert.status}
                    </span>
                  </div>
                  <p className="text-sm text-[#B5B5B5]">{alert.explanation}</p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => onNavigate('alerts')}
                    className="rounded-xl border border-[#262626] bg-[#111111] px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F] whitespace-nowrap shrink-0"
                  >
                    Explain
                  </button>
                  {alert.status === 'Pending Approval' && (
                    <button
                      type="button"
                      onClick={() => onNavigate('mitigation')}
                      className="rounded-xl border border-[#D93852] bg-[#8F162B] px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-[#D93852] whitespace-nowrap shrink-0"
                    >
                      Mitigate
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
