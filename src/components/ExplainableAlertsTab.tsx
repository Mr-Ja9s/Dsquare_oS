import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  Cell,
} from 'recharts';
import { Search, ShieldCheck, ArrowRight, ShieldAlert } from 'lucide-react';
import {
  Alert,
  AlertSeverity,
  AttackMode,
  SimulationSnapshot,
  TabId,
} from '../types/sdn';

interface ExplainableAlertsTabProps {
  snapshot: SimulationSnapshot;
  onLaunchAttack: (mode: AttackMode) => void;
  onNavigate: (tab: TabId) => void;
}

const severityStyle = (severity: AlertSeverity): string => {
  switch (severity) {
    case 'Critical':
      return 'border-[#D93852] bg-[#8F162B]/30 text-[#D93852]';
    case 'High':
      return 'border-[#8F162B] bg-[#200B10] text-[#D93852]';
    case 'Medium':
      return 'border-[#555555] bg-[#181818] text-white';
    case 'Low':
      return 'border-[#145943] bg-[#145943]/15 text-[#3BB78F]';
  }
};

export const ExplainableAlertsTab: React.FC<ExplainableAlertsTabProps> = ({
  snapshot,
  onLaunchAttack,
  onNavigate,
}) => {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | AlertSeverity>('ALL');
  const [sortBy, setSortBy] = useState<'newest' | 'risk'>('newest');

  const filteredAlerts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return snapshot.alerts
      .filter((a) => {
        if (severityFilter !== 'ALL' && a.severity !== severityFilter) return false;
        if (!q) return true;
        return (
          a.sourceIp.toLowerCase().includes(q) ||
          a.targetIp.toLowerCase().includes(q) ||
          a.attackType.toLowerCase().includes(q) ||
          a.explanation.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        if (sortBy === 'risk') return b.riskScore - a.riskScore;
        return b.id.localeCompare(a.id);
      });
  }, [snapshot.alerts, search, severityFilter, sortBy]);

  return (
    <div className="space-y-6">
      {/* Filter Header */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">
              Explainable GNN Security Alerts
            </h2>
            <p className="mt-1 text-xs text-[#B5B5B5]">
              Human-readable anomaly explanations backed by per-feature attribution weights
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#B5B5B5]" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search IP, attack type..."
                className="h-9 w-52 rounded-xl border border-[#242424] bg-[#111111] pl-8 pr-3 text-xs text-white placeholder-[#777777] focus:border-[#3BB78F] focus:outline-none"
              />
            </div>

            <div className="flex items-center rounded-xl border border-[#242424] bg-[#111111] p-0.5">
              {(['ALL', 'Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`rounded-lg px-2.5 py-1 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                    severityFilter === sev
                      ? sev === 'Critical' || sev === 'High'
                        ? 'bg-[#8F162B] text-white'
                        : 'bg-[#145943] text-white'
                      : 'text-[#B5B5B5] hover:text-white'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>

            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as 'newest' | 'risk')}
              aria-label="Sort alerts"
              className="h-9 rounded-xl border border-[#242424] bg-[#111111] px-3 text-xs text-white focus:border-[#3BB78F] focus:outline-none"
            >
              <option value="newest">Sort: Most Recent</option>
              <option value="risk">Sort: Highest Risk</option>
            </select>
          </div>
        </div>
      </div>

      {/* Alerts List */}
      {filteredAlerts.length === 0 ? (
        <div className="flex flex-col items-center justify-center rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] py-16 px-6 text-center">
          <ShieldCheck className="h-10 w-10 text-[#3BB78F]" />
          <h3 className="mt-4 text-base font-semibold text-white">
            {snapshot.alerts.length === 0
              ? 'No Security Alerts Generated Yet'
              : 'No Alerts Match Your Filters'}
          </h3>
          <p className="mt-1.5 max-w-md text-xs leading-relaxed text-[#B5B5B5]">
            {snapshot.alerts.length === 0
              ? 'The SDN topology is currently operating under normal baseline traffic. Launch an attack simulation to inspect plain-English GNN explanations and feature importance charts.'
              : 'Try clearing the search box or switching the severity filter back to ALL.'}
          </p>
          {snapshot.alerts.length === 0 && (
            <div className="mt-5 flex flex-wrap justify-center gap-2.5">
              <button
                type="button"
                onClick={() => onLaunchAttack('ddos')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#D93852] bg-[#8F162B] px-4 py-2 text-xs font-semibold text-white hover:bg-[#D93852] whitespace-nowrap shrink-0"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                Launch DDoS Simulation
              </button>
              <button
                type="button"
                onClick={() => onLaunchAttack('low_and_slow')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#2A2A2A] bg-[#111111] px-4 py-2 text-xs font-semibold text-white hover:border-[#D93852] whitespace-nowrap shrink-0"
              >
                Launch Low-and-Slow Attack
              </button>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-5">
          {filteredAlerts.map((alert: Alert) => (
            <div
              key={alert.id}
              className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5"
            >
              <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
                {/* Left: Plain-English Explanation & Metadata */}
                <div className="xl:col-span-6 flex flex-col justify-between space-y-4">
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span
                        className={`rounded-lg border px-2.5 py-0.5 text-xs font-semibold ${severityStyle(
                          alert.severity
                        )}`}
                      >
                        {alert.severity}
                      </span>
                      <span className="text-sm font-semibold text-white">
                        {alert.attackType}
                      </span>
                      <span className="text-[#555555]">·</span>
                      <span className="font-mono text-xs tabular-nums text-[#B5B5B5]">
                        {alert.id} · {alert.timestamp}
                      </span>
                    </div>

                    <p className="rounded-xl border border-[#242424] bg-[#111111] p-4 text-sm leading-relaxed text-white">
                      {alert.explanation}
                    </p>

                    <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
                      <div className="rounded-xl border border-[#1A1A1A] bg-[#070707] p-3">
                        <p className="text-[#B5B5B5]">Source → Target</p>
                        <p className="mt-1 font-mono text-white">
                          {alert.sourceIp} → {alert.targetIp}
                        </p>
                      </div>
                      <div className="rounded-xl border border-[#1A1A1A] bg-[#070707] p-3">
                        <p className="text-[#B5B5B5]">Rate Multiplier</p>
                        <p className="mt-1 font-mono tabular-nums font-semibold text-[#D93852]">
                          {alert.rateMultiplier}x normal
                        </p>
                      </div>
                      <div className="rounded-xl border border-[#1A1A1A] bg-[#070707] p-3">
                        <p className="text-[#B5B5B5]">Host Trust Score</p>
                        <p className="mt-1 font-mono tabular-nums text-white">
                          {alert.trustScore} / 100
                        </p>
                      </div>
                      <div className="rounded-xl border border-[#1A1A1A] bg-[#070707] p-3">
                        <p className="text-[#B5B5B5]">Recommended</p>
                        <p className="mt-1 font-semibold text-white">
                          {alert.recommendedAction}
                        </p>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center justify-between border-t border-[#1A1A1A] pt-3">
                    <span className="font-mono text-xs text-[#B5B5B5]">
                      Alert Status: <span className="text-white">{alert.status}</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => onNavigate('mitigation')}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#3BB78F] hover:underline whitespace-nowrap shrink-0"
                    >
                      Open in Mitigation Center
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {/* Right: Feature Importance Bar Chart */}
                <div className="xl:col-span-6 min-w-0 flex flex-col justify-between">
                  <div className="mb-2 flex items-center justify-between">
                    <h3 className="text-xs font-semibold text-white">
                      GNN Feature-Importance Attribution (%)
                    </h3>
                    <span className="font-mono text-xs tabular-nums text-[#D93852]">
                      Risk {alert.riskScore}/100
                    </span>
                  </div>

                  <div className="h-[220px] w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={alert.featureImportances}
                        layout="vertical"
                        margin={{ top: 4, right: 20, left: 10, bottom: 4 }}
                      >
                        <XAxis
                          type="number"
                          domain={[0, 100]}
                          stroke="#777777"
                          fontSize={11}
                          tickLine={false}
                        />
                        <YAxis
                          type="category"
                          dataKey="feature"
                          width={126}
                          stroke="#B5B5B5"
                          fontSize={11}
                          tickLine={false}
                          axisLine={false}
                        />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#111111',
                            border: '1px solid #2A2A2A',
                            borderRadius: '10px',
                            fontSize: '12px',
                            color: '#FFFFFF',
                          }}
                          formatter={(value, _name, item) => {
                            const label =
                              item &&
                              typeof item === 'object' &&
                              'payload' in item &&
                              item.payload &&
                              typeof item.payload === 'object' &&
                              'valueLabel' in item.payload
                                ? String((item.payload as { valueLabel?: string }).valueLabel ?? '')
                                : '';
                            return [`${value ?? 0}%${label ? ` (${label})` : ''}`, 'Attribution'];
                          }}
                        />
                        <Bar dataKey="importance" radius={[0, 6, 6, 0]} barSize={16}>
                          {alert.featureImportances.map((entry, idx) => (
                            <Cell
                              key={idx}
                              fill={entry.importance >= 70 ? '#D93852' : '#3BB78F'}
                            />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
