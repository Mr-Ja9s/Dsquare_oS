import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { ArrowUpDown, Search } from 'lucide-react';
import { Flow, SimulationSnapshot } from '../types/sdn';
import {
  SIMULATED_CONFUSION_MATRIX,
  SIMULATED_MODEL_BENCHMARKS,
  SIMULATED_ROC_CURVE,
} from '../services/mockSdnService';

interface GnnDetectionTabProps {
  snapshot: SimulationSnapshot;
}

type SortKey = 'packetsPerSec' | 'bytesPerSec' | 'confidence' | 'sourceIp';

export const GnnDetectionTab: React.FC<GnnDetectionTabProps> = ({ snapshot }) => {
  const [search, setSearch] = useState('');
  const [predictionFilter, setPredictionFilter] = useState<'ALL' | 'Normal' | 'DDoS'>('ALL');
  const [protocolFilter, setProtocolFilter] = useState<string>('ALL');
  const [sortKey, setSortKey] = useState<SortKey>('packetsPerSec');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir('desc');
    }
  };

  const filteredFlows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return snapshot.flows
      .filter((f) => {
        if (predictionFilter !== 'ALL' && f.prediction !== predictionFilter) return false;
        if (protocolFilter !== 'ALL' && f.protocol !== protocolFilter) return false;
        if (!q) return true;
        return (
          f.sourceIp.toLowerCase().includes(q) ||
          f.destIp.toLowerCase().includes(q) ||
          f.protocol.toLowerCase().includes(q) ||
          f.switchId.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const mult = sortDir === 'asc' ? 1 : -1;
        if (sortKey === 'sourceIp') {
          return a.sourceIp.localeCompare(b.sourceIp) * mult;
        }
        return (a[sortKey] - b[sortKey]) * mult;
      });
  }, [snapshot.flows, search, predictionFilter, protocolFilter, sortKey, sortDir]);

  const ddosFlowsCount = snapshot.flows.filter((f) => f.prediction === 'DDoS').length;

  const pipelineStages = [
    {
      step: '01',
      title: 'Flow Stats',
      detail: `${snapshot.totalFlows} active OpenFlow flows`,
      sub: 'Ryu ofctl_rest telemetry',
    },
    {
      step: '02',
      title: 'Graph Builder',
      detail: `${snapshot.hosts.length + snapshot.switches.length} nodes · ${snapshot.links.length} edges`,
      sub: 'Dynamic PyG adjacency tensor',
    },
    {
      step: '03',
      title: 'Topology-Aware GNN',
      detail: '2-Layer Edge-Weighted GAT',
      sub: '9.4 ms simulated inference',
    },
    {
      step: '04',
      title: 'Risk Score',
      detail: `${snapshot.riskScore} / 100 composite`,
      sub: ddosFlowsCount > 0 ? `${ddosFlowsCount} malicious flows` : 'Baseline safe',
    },
    {
      step: '05',
      title: 'Localization',
      detail:
        snapshot.attackPaths.length > 0
          ? `${snapshot.attackPaths.length} source paths ranked`
          : 'No hostile origin',
      sub: 'Top-K gradient attribution',
    },
  ];

  const cm = SIMULATED_CONFUSION_MATRIX;
  const totalSamples = cm.trueNegative + cm.falsePositive + cm.falseNegative + cm.truePositive;

  return (
    <div className="space-y-6">
      {/* Pipeline Strip */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-white">
              Topology-Aware GNN Detection Pipeline
            </h2>
            <p className="text-xs text-[#B5B5B5]">
              End-to-end graph inference workflow from OpenFlow flow statistics to source localization
            </p>
          </div>
          <span className="font-mono text-xs text-[#B5B5B5]">
            Simulated PyTorch Geometric Inference Stage
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-5">
          {pipelineStages.map((stage, idx) => {
            const isAlertStage = idx >= 3 && snapshot.riskScore >= 50;
            return (
              <div
                key={stage.title}
                className={`relative rounded-xl border p-4 ${
                  isAlertStage
                    ? 'border-[#8F162B] bg-[#180A0D]'
                    : 'border-[#1F1F1F] bg-[#111111]'
                }`}
              >
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono text-[#B5B5B5]">{stage.step}</span>
                  <span
                    className={`font-mono font-semibold ${
                      isAlertStage ? 'text-[#D93852]' : 'text-[#3BB78F]'
                    }`}
                  >
                    {idx < 4 ? '→' : '●'}
                  </span>
                </div>
                <p className="mt-2 text-sm font-semibold text-white">{stage.title}</p>
                <p className="mt-1 font-mono text-xs tabular-nums text-white">
                  {stage.detail}
                </p>
                <p className="mt-1 text-xs text-[#B5B5B5]">{stage.sub}</p>
              </div>
            );
          })}
        </div>
      </div>

      {/* Per-Flow Results Table */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <div className="mb-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">
              Per-Flow GNN Classification Table
            </h2>
            <p className="text-xs text-[#B5B5B5]">
              Search, filter, and sort live simulated flow predictions across switches s1–s3
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#B5B5B5]" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search IP, protocol, switch..."
                className="h-9 w-56 rounded-xl border border-[#242424] bg-[#111111] pl-8 pr-3 text-xs text-white placeholder-[#777777] focus:border-[#3BB78F] focus:outline-none"
              />
            </div>

            <div className="flex items-center rounded-xl border border-[#242424] bg-[#111111] p-0.5">
              {(['ALL', 'Normal', 'DDoS'] as const).map((status) => (
                <button
                  key={status}
                  type="button"
                  onClick={() => setPredictionFilter(status)}
                  className={`rounded-lg px-2.5 py-1 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                    predictionFilter === status
                      ? status === 'DDoS'
                        ? 'bg-[#8F162B] text-white'
                        : 'bg-[#145943] text-white'
                      : 'text-[#B5B5B5] hover:text-white'
                  }`}
                >
                  {status}
                </button>
              ))}
            </div>

            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              aria-label="Filter by protocol"
              className="h-9 rounded-xl border border-[#242424] bg-[#111111] px-3 text-xs text-white focus:border-[#3BB78F] focus:outline-none"
            >
              <option value="ALL">All Protocols</option>
              <option value="TCP SYN">TCP SYN</option>
              <option value="UDP">UDP</option>
              <option value="HTTP">HTTP</option>
              <option value="HTTPS">HTTPS</option>
              <option value="ICMP">ICMP</option>
              <option value="ARP">ARP</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#1F1F1F] text-[#B5B5B5]">
                <th className="py-3 pr-4 font-semibold">
                  <button
                    type="button"
                    onClick={() => toggleSort('sourceIp')}
                    className="inline-flex items-center gap-1 hover:text-white"
                  >
                    Source IP
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="py-3 px-3 font-semibold">Destination IP</th>
                <th className="py-3 px-3 font-semibold">Switch</th>
                <th className="py-3 px-3 font-semibold">Protocol</th>
                <th className="py-3 px-3 text-right font-semibold">
                  <button
                    type="button"
                    onClick={() => toggleSort('packetsPerSec')}
                    className="inline-flex items-center gap-1 hover:text-white"
                  >
                    Packets / s
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="py-3 px-3 text-right font-semibold">
                  <button
                    type="button"
                    onClick={() => toggleSort('bytesPerSec')}
                    className="inline-flex items-center gap-1 hover:text-white"
                  >
                    Bytes / s
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
                <th className="py-3 px-3 font-semibold">Prediction</th>
                <th className="py-3 pl-3 text-right font-semibold">
                  <button
                    type="button"
                    onClick={() => toggleSort('confidence')}
                    className="inline-flex items-center gap-1 hover:text-white"
                  >
                    Confidence
                    <ArrowUpDown className="h-3 w-3" />
                  </button>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#171717]">
              {filteredFlows.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-[#B5B5B5]">
                    No flows match your current search or filter criteria.
                  </td>
                </tr>
              ) : (
                filteredFlows.map((flow: Flow) => {
                  const isAttack = flow.prediction === 'DDoS';
                  return (
                    <tr
                      key={flow.id}
                      className={`transition-colors hover:bg-[#111111] ${
                        isAttack ? 'bg-[#17090C]/60' : ''
                      }`}
                    >
                      <td className="py-3 pr-4 font-mono tabular-nums text-white">
                        {flow.sourceIp}
                      </td>
                      <td className="py-3 px-3 font-mono tabular-nums text-white">
                        {flow.destIp}
                      </td>
                      <td className="py-3 px-3 font-mono text-[#B5B5B5]">
                        {flow.switchId}
                      </td>
                      <td className="py-3 px-3 font-mono text-white">
                        {flow.protocol}
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums font-semibold text-white">
                        {flow.packetsPerSec.toLocaleString()}
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums text-[#B5B5B5]">
                        {flow.bytesPerSec.toLocaleString()}
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 font-semibold ${
                            isAttack
                              ? 'border-[#D93852] bg-[#8F162B]/25 text-[#D93852]'
                              : 'border-[#145943] bg-[#145943]/15 text-[#3BB78F]'
                          }`}
                        >
                          {flow.prediction}
                        </span>
                      </td>
                      <td className="py-3 pl-3 text-right font-mono tabular-nums text-white">
                        {flow.confidence.toFixed(1)}%
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Model Comparison Table */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-white">
              Model Benchmark Comparison
            </h2>
            <p className="text-xs text-[#B5B5B5]">
              Comparative evaluation against classical ML and plain GCN baselines (Simulated Demo Values)
            </p>
          </div>
          <span className="rounded-lg border border-[#262626] bg-[#111111] px-2.5 py-1 font-mono text-xs text-[#B5B5B5]">
            Simulated Demo Values
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#1F1F1F] text-[#B5B5B5]">
                <th className="py-3 pr-4 font-semibold">Model Architecture</th>
                <th className="py-3 px-3 text-right font-semibold">Accuracy</th>
                <th className="py-3 px-3 text-right font-semibold">Precision</th>
                <th className="py-3 px-3 text-right font-semibold">Recall</th>
                <th className="py-3 px-3 text-right font-semibold">F1 Score</th>
                <th className="py-3 px-3 text-right font-semibold">False-Positive Rate</th>
                <th className="py-3 pl-3 text-right font-semibold">Detection Latency</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#171717]">
              {SIMULATED_MODEL_BENCHMARKS.map((row) => (
                <tr
                  key={row.model}
                  className={
                    row.isProposed
                      ? 'bg-[#0A1E17] font-semibold text-white'
                      : 'text-[#B5B5B5] hover:bg-[#111111]'
                  }
                >
                  <td className="py-3.5 pr-4">
                    <span className={row.isProposed ? 'text-white' : 'text-white/90'}>
                      {row.model}
                    </span>
                  </td>
                  <td
                    className={`py-3.5 px-3 text-right font-mono tabular-nums ${
                      row.isProposed ? 'text-[#3BB78F]' : 'text-white'
                    }`}
                  >
                    {row.accuracy.toFixed(1)}%
                  </td>
                  <td className="py-3.5 px-3 text-right font-mono tabular-nums text-white">
                    {row.precision.toFixed(1)}%
                  </td>
                  <td className="py-3.5 px-3 text-right font-mono tabular-nums text-white">
                    {row.recall.toFixed(1)}%
                  </td>
                  <td className="py-3.5 px-3 text-right font-mono tabular-nums text-white">
                    {row.f1.toFixed(1)}%
                  </td>
                  <td
                    className={`py-3.5 px-3 text-right font-mono tabular-nums ${
                      row.fpr > 2 ? 'text-[#D93852]' : 'text-[#3BB78F]'
                    }`}
                  >
                    {row.fpr.toFixed(1)}%
                  </td>
                  <td className="py-3.5 pl-3 text-right font-mono tabular-nums text-white">
                    {row.latencyMs.toFixed(1)} ms
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Confusion Matrix + ROC Curve */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Confusion Matrix */}
        <div className="xl:col-span-5 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-white">
              Confusion Matrix (Proposed GNN)
            </h2>
            <p className="text-xs text-[#B5B5B5]">
              Simulated validation split ({totalSamples.toLocaleString()} SDN flow windows)
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3 pt-2">
            <div className="rounded-xl border border-[#145943] bg-[#0A1E17] p-4">
              <p className="text-xs text-[#B5B5B5]">True Negative (Normal)</p>
              <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-[#3BB78F]">
                {cm.trueNegative.toLocaleString()}
              </p>
              <p className="mt-1 font-mono text-xs text-[#B5B5B5]">
                {((cm.trueNegative / totalSamples) * 100).toFixed(1)}% of total
              </p>
            </div>
            <div className="rounded-xl border border-[#451822] bg-[#180A0D] p-4">
              <p className="text-xs text-[#B5B5B5]">False Positive</p>
              <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-[#D93852]">
                {cm.falsePositive.toLocaleString()}
              </p>
              <p className="mt-1 font-mono text-xs text-[#B5B5B5]">
                {((cm.falsePositive / totalSamples) * 100).toFixed(2)}% FPR
              </p>
            </div>
            <div className="rounded-xl border border-[#451822] bg-[#180A0D] p-4">
              <p className="text-xs text-[#B5B5B5]">False Negative</p>
              <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-[#D93852]">
                {cm.falseNegative.toLocaleString()}
              </p>
              <p className="mt-1 font-mono text-xs text-[#B5B5B5]">
                {((cm.falseNegative / totalSamples) * 100).toFixed(2)}% missed
              </p>
            </div>
            <div className="rounded-xl border border-[#145943] bg-[#0A1E17] p-4">
              <p className="text-xs text-[#B5B5B5]">True Positive (DDoS)</p>
              <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-[#3BB78F]">
                {cm.truePositive.toLocaleString()}
              </p>
              <p className="mt-1 font-mono text-xs text-[#B5B5B5]">
                {((cm.truePositive / totalSamples) * 100).toFixed(1)}% of total
              </p>
            </div>
          </div>
        </div>

        {/* ROC Curve */}
        <div className="xl:col-span-7 min-w-0 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">
                ROC Curve Comparison (Simulated)
              </h2>
              <p className="text-xs text-[#B5B5B5]">
                True Positive Rate vs False Positive Rate across threshold sweeps
              </p>
            </div>
            <span className="font-mono text-xs text-[#3BB78F] tabular-nums">
              Proposed AUC = 0.994
            </span>
          </div>

          <div className="h-[250px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart
                data={SIMULATED_ROC_CURVE}
                margin={{ top: 8, right: 16, left: 0, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#181818" />
                <XAxis
                  dataKey="fpr"
                  stroke="#777777"
                  fontSize={11}
                  label={{
                    value: 'False Positive Rate',
                    position: 'insideBottom',
                    offset: -2,
                    fill: '#888888',
                    fontSize: 11,
                  }}
                />
                <YAxis
                  domain={[0, 1]}
                  stroke="#777777"
                  fontSize={11}
                  label={{
                    value: 'TPR',
                    angle: -90,
                    position: 'insideLeft',
                    fill: '#888888',
                    fontSize: 11,
                  }}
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
                <Legend wrapperStyle={{ fontSize: '11px', color: '#B5B5B5' }} />
                <Line
                  type="monotone"
                  dataKey="proposedGnn"
                  name="Proposed Robust GNN"
                  stroke="#3BB78F"
                  strokeWidth={2.5}
                  dot={false}
                />
                <Line
                  type="monotone"
                  dataKey="plainGcn"
                  name="Plain GCN"
                  stroke="#FFFFFF"
                  strokeWidth={1.8}
                  strokeDasharray="4 3"
                  dot={false}
                />
                <Line
                  type="monotone"
                  dataKey="xgboost"
                  name="XGBoost"
                  stroke="#B5B5B5"
                  strokeWidth={1.5}
                  dot={false}
                />
                <Line
                  type="monotone"
                  dataKey="randomForest"
                  name="Random Forest"
                  stroke="#8F162B"
                  strokeWidth={1.5}
                  strokeDasharray="3 3"
                  dot={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
};
