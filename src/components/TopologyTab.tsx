import React, { useMemo, useState } from 'react';
import {
  AttackMode,
  SimulationSnapshot,
  TabId,
} from '../types/sdn';
import { SelectedNodeInfo, TopologyGraph } from './TopologyGraph';
import { ShieldAlert, ShieldCheck, RotateCcw, Radio, ArrowRight } from 'lucide-react';

interface TopologyTabProps {
  snapshot: SimulationSnapshot;
  onLaunchAttack: (mode: AttackMode) => void;
  onReset: () => void;
  onNavigate: (tab: TabId) => void;
}

export const TopologyTab: React.FC<TopologyTabProps> = ({
  snapshot,
  onLaunchAttack,
  onReset,
  onNavigate,
}) => {
  const [selectedId, setSelectedId] = useState<string>('h3');

  const selectedNode: SelectedNodeInfo = useMemo(() => {
    if (selectedId === snapshot.controller.id) {
      return { kind: 'controller', data: snapshot.controller };
    }
    const sw = snapshot.switches.find((s) => s.id === selectedId);
    if (sw) return { kind: 'switch', data: sw };
    const host =
      snapshot.hosts.find((h) => h.id === selectedId) ??
      snapshot.hosts[2] ??
      snapshot.hosts[0];
    if (!host) return { kind: 'controller', data: snapshot.controller };
    return { kind: 'host', data: host };
  }, [selectedId, snapshot]);

  const scenarioButtons: Array<{
    label: string;
    mode: AttackMode;
    danger?: boolean;
  }> = [
    { label: 'Start Normal Traffic', mode: 'normal' },
    { label: 'Launch DDoS Simulation', mode: 'ddos', danger: true },
    { label: 'Launch Low-and-Slow Attack', mode: 'low_and_slow', danger: true },
    { label: 'Launch Spoofing Attack', mode: 'spoofing', danger: true },
  ];

  return (
    <div className="space-y-6">
      {/* Control Bar */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-white">
              Interactive SDN Topology Control
            </h2>
            <p className="mt-1 text-sm text-[#B5B5B5]">
              Simulate realistic attack topologies across OpenFlow switches s1, s2, s3 and hosts 10.0.0.1–10.0.0.10.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {scenarioButtons.map((btn) => {
              const isActive = snapshot.attackMode === btn.mode;
              const baseClasses = btn.danger
                ? isActive
                  ? 'border-[#D93852] bg-[#8F162B] text-white glow-red'
                  : 'border-[#441721] bg-[#180A0D] text-white hover:border-[#D93852] hover:bg-[#8F162B]/40'
                : isActive
                ? 'border-[#3BB78F] bg-[#145943] text-white glow-green'
                : 'border-[#21463A] bg-[#0A1C16] text-white hover:border-[#3BB78F]';

              return (
                <button
                  key={btn.mode}
                  type="button"
                  onClick={() => onLaunchAttack(btn.mode)}
                  className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition-all duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F] ${baseClasses}`}
                >
                  {btn.danger ? (
                    <ShieldAlert className="h-3.5 w-3.5" />
                  ) : (
                    <Radio className="h-3.5 w-3.5" />
                  )}
                  {btn.label}
                </button>
              );
            })}

            <button
              type="button"
              onClick={onReset}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#2A2A2A] bg-[#111111] px-3.5 py-2 text-xs font-semibold text-[#B5B5B5] transition-colors hover:border-white/40 hover:text-white whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3BB78F]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset
            </button>
          </div>
        </div>
      </div>

      {/* Main Split: Graph + Inspector */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
        <div className="xl:col-span-8">
          <TopologyGraph
            controller={snapshot.controller}
            switches={snapshot.switches}
            hosts={snapshot.hosts}
            links={snapshot.links}
            attackPaths={snapshot.attackPaths}
            selectedNodeId={selectedId}
            onSelectNode={(info) => setSelectedId(info.data.id)}
          />
        </div>

        {/* Node Inspector Panel */}
        <div className="xl:col-span-4 space-y-5">
          <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
            <div className="flex items-start justify-between gap-3 border-b border-[#1F1F1F] pb-4">
              <div>
                <p className="text-xs font-medium text-[#B5B5B5]">
                  Selected {selectedNode.kind === 'host' ? 'Host Node' : selectedNode.kind === 'switch' ? 'OpenFlow Switch' : 'SDN Controller'}
                </p>
                <h3 className="mt-1 text-lg font-semibold text-white font-mono">
                  {selectedNode.kind === 'host'
                    ? `${selectedNode.data.id} · ${selectedNode.data.ip}`
                    : selectedNode.data.name}
                </h3>
              </div>

              <span
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-semibold whitespace-nowrap shrink-0 ${
                  selectedNode.data.status === 'normal'
                    ? 'border-[#145943] bg-[#145943]/15 text-[#3BB78F]'
                    : 'border-[#8F162B] bg-[#8F162B]/20 text-[#D93852]'
                }`}
              >
                {selectedNode.data.status === 'normal' ? (
                  <ShieldCheck className="h-3.5 w-3.5" />
                ) : (
                  <ShieldAlert className="h-3.5 w-3.5" />
                )}
                {selectedNode.data.status.toUpperCase()}
              </span>
            </div>

            {selectedNode.kind === 'host' && (
              <div className="mt-4 space-y-4">
                <dl className="divide-y divide-[#1A1A1A] text-sm">
                  <div className="flex items-center justify-between py-2.5">
                    <dt className="text-[#B5B5B5]">Role</dt>
                    <dd className="font-medium text-white">{selectedNode.data.role}</dd>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <dt className="text-[#B5B5B5]">IP Address</dt>
                    <dd className="font-mono tabular-nums text-white">{selectedNode.data.ip}</dd>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <dt className="text-[#B5B5B5]">MAC Address</dt>
                    <dd
                      className={`font-mono tabular-nums ${
                        selectedNode.data.spoofingDetected ? 'text-[#D93852]' : 'text-white'
                      }`}
                    >
                      {selectedNode.data.mac}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <dt className="text-[#B5B5B5]">Switch Port</dt>
                    <dd className="font-mono tabular-nums text-white">
                      {selectedNode.data.switchId} : eth{selectedNode.data.switchPort}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <dt className="text-[#B5B5B5]">Packets / sec</dt>
                    <dd className="font-mono tabular-nums font-semibold text-white">
                      {selectedNode.data.packetsPerSec.toLocaleString()} pps
                    </dd>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <dt className="text-[#B5B5B5]">Bytes / sec</dt>
                    <dd className="font-mono tabular-nums text-white">
                      {(selectedNode.data.bytesPerSec / 1024).toFixed(1)} KB/s
                    </dd>
                  </div>
                </dl>

                {/* Trust Score Bar */}
                <div className="space-y-1.5 pt-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-[#B5B5B5]">Trust Score</span>
                    <span className="font-mono tabular-nums font-semibold text-white">
                      {selectedNode.data.trustScore} / 100
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-[#161616]">
                    <div
                      className="h-full rounded-full transition-all duration-300"
                      style={{
                        width: `${selectedNode.data.trustScore}%`,
                        backgroundColor:
                          selectedNode.data.trustScore < 55 ? '#D93852' : '#3BB78F',
                      }}
                    />
                  </div>
                </div>

                {/* Risk Contribution Bar */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-[#B5B5B5]">GNN Risk Contribution</span>
                    <span
                      className={`font-mono tabular-nums font-semibold ${
                        selectedNode.data.riskContribution >= 50
                          ? 'text-[#D93852]'
                          : 'text-[#3BB78F]'
                      }`}
                    >
                      {selectedNode.data.riskContribution}%
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-[#161616]">
                    <div
                      className="h-full rounded-full transition-all duration-300"
                      style={{
                        width: `${selectedNode.data.riskContribution}%`,
                        backgroundColor:
                          selectedNode.data.riskContribution >= 50
                            ? '#D93852'
                            : '#145943',
                      }}
                    />
                  </div>
                </div>

                {selectedNode.data.spoofingDetected && selectedNode.data.spoofingReason && (
                  <div className="rounded-xl border border-[#8F162B] bg-[#1E090E] p-3 text-xs leading-relaxed text-white">
                    <span className="font-semibold text-[#D93852]">Spoofing Alert: </span>
                    {selectedNode.data.spoofingReason}
                  </div>
                )}
              </div>
            )}

            {selectedNode.kind === 'switch' && (
              <dl className="mt-4 divide-y divide-[#1A1A1A] text-sm">
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">Role</dt>
                  <dd className="text-white">{selectedNode.data.role}</dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">OpenFlow DPID</dt>
                  <dd className="font-mono text-xs text-white">{selectedNode.data.dpid}</dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">Active Ports</dt>
                  <dd className="font-mono tabular-nums text-white">{selectedNode.data.activePorts}</dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">Throughput</dt>
                  <dd className="font-mono tabular-nums text-white">
                    {selectedNode.data.packetsPerSec.toLocaleString()} pps
                  </dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">Trust Score</dt>
                  <dd className="font-mono tabular-nums text-white">
                    {selectedNode.data.trustScore} / 100
                  </dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">Risk Contribution</dt>
                  <dd
                    className={`font-mono tabular-nums font-semibold ${
                      selectedNode.data.riskContribution >= 40
                        ? 'text-[#D93852]'
                        : 'text-[#3BB78F]'
                    }`}
                  >
                    {selectedNode.data.riskContribution}%
                  </dd>
                </div>
              </dl>
            )}

            {selectedNode.kind === 'controller' && (
              <dl className="mt-4 divide-y divide-[#1A1A1A] text-sm">
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">Controller IP</dt>
                  <dd className="font-mono text-white">{selectedNode.data.ip}</dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">Southbound Protocol</dt>
                  <dd className="font-mono text-white">{selectedNode.data.protocol}</dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">Installed Flow Rules</dt>
                  <dd className="font-mono tabular-nums text-white">
                    {selectedNode.data.flowRulesInstalled}
                  </dd>
                </div>
                <div className="flex items-center justify-between py-2.5">
                  <dt className="text-[#B5B5B5]">Managed Switches</dt>
                  <dd className="font-mono text-white">
                    {snapshot.switches.map((s) => s.id).join(', ')}
                  </dd>
                </div>
              </dl>
            )}
          </div>

          {/* Active Attack Paths Summary */}
          <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Active Attack Paths</h3>
              {snapshot.attackPaths.length > 0 && (
                <button
                  type="button"
                  onClick={() => onNavigate('mitigation')}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-[#D93852] hover:underline whitespace-nowrap shrink-0"
                >
                  Mitigate
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            {snapshot.attackPaths.length === 0 ? (
              <p className="mt-3 text-xs leading-relaxed text-[#B5B5B5]">
                No malicious paths detected. Launch a DDoS, Low-and-Slow, or Spoofing simulation above to visualize live attack routing.
              </p>
            ) : (
              <ul className="mt-3 space-y-2">
                {snapshot.attackPaths.map((path, idx) => (
                  <li
                    key={idx}
                    className="flex items-center justify-between rounded-xl border border-[#3E151F] bg-[#17090C] px-3 py-2 font-mono text-xs text-white"
                  >
                    <span>{path.join(' → ')}</span>
                    <span className="text-[#D93852] font-semibold">HIGH RISK</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
