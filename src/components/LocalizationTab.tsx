import React, { useMemo, useState } from 'react';
import {
  AttackMode,
  SimulationSnapshot,
  TabId,
} from '../types/sdn';
import { TopologyGraph } from './TopologyGraph';
import { Crosshair, ShieldAlert, ArrowRight } from 'lucide-react';

interface LocalizationTabProps {
  snapshot: SimulationSnapshot;
  onLaunchAttack: (mode: AttackMode) => void;
  onNavigate: (tab: TabId) => void;
}

export const LocalizationTab: React.FC<LocalizationTabProps> = ({
  snapshot,
  onLaunchAttack,
  onNavigate,
}) => {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(
    snapshot.targetHostId ?? 'h3'
  );

  const rankedSources = useMemo(() => {
    const sorted = [...snapshot.hosts].sort(
      (a, b) => b.riskContribution - a.riskContribution
    );
    const totalRisk = sorted.reduce((acc, h) => acc + Math.max(1, h.riskContribution), 0);

    return sorted.map((h, index) => {
      const top1Prob = Math.min(
        99,
        Math.round((h.riskContribution / Math.max(1, totalRisk)) * 100 * 2.4)
      );
      const top3Prob = Math.min(99, Math.round(top1Prob + (index < 3 ? 22 : 6)));
      return {
        host: h,
        rank: index + 1,
        top1Prob: h.riskContribution > 20 ? top1Prob : Math.min(8, top1Prob),
        top3Prob: h.riskContribution > 20 ? top3Prob : Math.min(14, top3Prob),
      };
    });
  }, [snapshot.hosts]);

  const targetHost = snapshot.hosts.find((h) => h.id === snapshot.targetHostId);
  const suspiciousCount = snapshot.hosts.filter((h) => h.status === 'suspicious').length;

  return (
    <div className="space-y-6">
      {/* Target Summary Banner */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div
          className={`rounded-2xl border p-5 ${
            targetHost
              ? 'border-[#8F162B] bg-[#17090C] glow-red'
              : 'border-[#1F1F1F] bg-[#0A0A0A]'
          }`}
        >
          <div className="flex items-center justify-between">
            <p className="text-xs font-medium text-[#B5B5B5]">Identified Target Host</p>
            <Crosshair
              className={`h-4 w-4 ${targetHost ? 'text-[#D93852]' : 'text-[#3BB78F]'}`}
            />
          </div>
          {targetHost ? (
            <>
              <p className="mt-2 font-mono text-xl font-bold text-white">
                {targetHost.id} · {targetHost.ip}
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                {targetHost.role} on {targetHost.switchId}:eth{targetHost.switchPort} · Receiving{' '}
                <span className="font-mono text-[#D93852] tabular-nums">
                  {targetHost.packetsPerSec.toLocaleString()} pps
                </span>
              </p>
            </>
          ) : (
            <>
              <p className="mt-2 text-lg font-semibold text-[#3BB78F]">
                No Host Under Attack
              </p>
              <p className="mt-1 text-xs text-[#B5B5B5]">
                Launch a simulation to localize hostile source nodes and trace paths.
              </p>
            </>
          )}
        </div>

        <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <p className="text-xs font-medium text-[#B5B5B5]">Top-1 / Top-3 Attribution</p>
          <p className="mt-2 font-mono text-xl font-bold tabular-nums text-white">
            {suspiciousCount > 0 && rankedSources[0]
              ? `${rankedSources[0].host.ip}`
              : 'Baseline Nominal'}
          </p>
          <p className="mt-1 text-xs text-[#B5B5B5]">
            {suspiciousCount > 0 && rankedSources[0]
              ? `Primary origin (${rankedSources[0].host.id}) · ${suspiciousCount} converging sources localized`
              : `All ${snapshot.hosts.length} subnet hosts below localization risk threshold`}
          </p>
        </div>

        <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5 flex flex-col justify-between">
          <p className="text-xs font-medium text-[#B5B5B5]">Quick Localization Actions</p>
          <div className="mt-3 flex flex-wrap gap-2">
            {suspiciousCount === 0 ? (
              <button
                type="button"
                onClick={() => onLaunchAttack('ddos')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#D93852] bg-[#8F162B] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#D93852] whitespace-nowrap shrink-0"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                Run DDoS Localization Demo
              </button>
            ) : (
              <button
                type="button"
                onClick={() => onNavigate('mitigation')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#D93852] bg-[#8F162B] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#D93852] whitespace-nowrap shrink-0"
              >
                Mitigate Ranked Sources
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Main Split: Ranked Table + Attack Path Topology */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
        {/* Ranked Source Hosts Table */}
        <div className="xl:col-span-6 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-white">
              Ranked Suspicious Source Hosts
            </h2>
            <p className="text-xs text-[#B5B5B5]">
              GNN node gradient attribution ranked by risk score with Top-1 and Top-3 suspicion probability bars
            </p>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[520px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1F1F1F] text-[#B5B5B5]">
                  <th className="py-2.5 pr-2 font-semibold">Rank</th>
                  <th className="py-2.5 px-2 font-semibold">Host / IP</th>
                  <th className="py-2.5 px-2 text-right font-semibold">Risk</th>
                  <th className="py-2.5 px-3 font-semibold">Top-1 Suspicion</th>
                  <th className="py-2.5 pl-3 font-semibold">Top-3 Suspicion</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#171717]">
                {rankedSources.slice(0, 8).map(({ host, rank, top1Prob, top3Prob }) => {
                  const isHigh = host.status === 'suspicious';
                  return (
                    <tr
                      key={host.id}
                      onClick={() => setSelectedNodeId(host.id)}
                      className={`cursor-pointer transition-colors hover:bg-[#111111] ${
                        selectedNodeId === host.id ? 'bg-[#141414]' : ''
                      }`}
                    >
                      <td className="py-3 pr-2 font-mono tabular-nums text-[#B5B5B5]">
                        #{rank}
                      </td>
                      <td className="py-3 px-2">
                        <div className="font-mono font-semibold text-white">
                          {host.id} · {host.ip}
                        </div>
                        <div className="text-[11px] text-[#B5B5B5]">
                          {host.switchId}:eth{host.switchPort} · {host.status}
                        </div>
                      </td>
                      <td
                        className={`py-3 px-2 text-right font-mono tabular-nums font-bold ${
                          isHigh ? 'text-[#D93852]' : 'text-[#3BB78F]'
                        }`}
                      >
                        {host.riskContribution}
                      </td>
                      <td className="py-3 px-3">
                        <div className="flex items-center gap-2">
                          <div className="h-2 w-24 overflow-hidden rounded-full bg-[#181818]">
                            <div
                              className="h-full rounded-full transition-all duration-300"
                              style={{
                                width: `${top1Prob}%`,
                                backgroundColor: isHigh ? '#D93852' : '#145943',
                              }}
                            />
                          </div>
                          <span className="font-mono tabular-nums text-white w-8 text-right">
                            {top1Prob}%
                          </span>
                        </div>
                      </td>
                      <td className="py-3 pl-3">
                        <div className="flex items-center gap-2">
                          <div className="h-2 w-24 overflow-hidden rounded-full bg-[#181818]">
                            <div
                              className="h-full rounded-full transition-all duration-300"
                              style={{
                                width: `${top3Prob}%`,
                                backgroundColor: isHigh ? '#8F162B' : '#3BB78F',
                              }}
                            />
                          </div>
                          <span className="font-mono tabular-nums text-[#B5B5B5] w-8 text-right">
                            {top3Prob}%
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Highlighted Attack Path Topology */}
        <div className="xl:col-span-6 space-y-4">
          <TopologyGraph
            controller={snapshot.controller}
            switches={snapshot.switches}
            hosts={snapshot.hosts}
            links={snapshot.links}
            attackPaths={snapshot.attackPaths}
            selectedNodeId={selectedNodeId}
            onSelectNode={(n) => setSelectedNodeId(n.data.id)}
            compact
          />

          <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-4">
            <h3 className="text-xs font-semibold text-white">
              Traced Multi-Hop Attack Paths
            </h3>
            {snapshot.attackPaths.length === 0 ? (
              <p className="mt-2 text-xs text-[#B5B5B5]">
                No hostile ingress paths currently active across core or edge switches.
              </p>
            ) : (
              <div className="mt-2.5 flex flex-wrap gap-2">
                {snapshot.attackPaths.map((p, idx) => (
                  <span
                    key={idx}
                    className="rounded-lg border border-[#471823] bg-[#1A0A0E] px-2.5 py-1.5 font-mono text-xs text-white"
                  >
                    {p.join(' → ')}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
