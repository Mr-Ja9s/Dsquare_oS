import React, { useState } from 'react';
import {
  AttackMode,
  MitigationAction,
  MitigationActionType,
  SimulationSnapshot,
} from '../types/sdn';
import { buildRyuFlowRule } from '../services/mockSdnService';
import {
  CheckCircle2,
  XCircle,
  ShieldCheck,
  ShieldAlert,
  Unlock,
  Terminal,
} from 'lucide-react';

interface MitigationCenterTabProps {
  snapshot: SimulationSnapshot;
  onDecideMitigation: (
    id: string,
    decision: 'approve' | 'reject',
    chosenAction?: MitigationActionType
  ) => void;
  onApproveAll: (actionOverrides?: Record<string, MitigationActionType>) => void;
  onReleaseBlock: (hostId: string) => void;
  onLaunchAttack: (mode: AttackMode) => void;
}

const ACTION_OPTIONS: MitigationActionType[] = [
  'Monitor',
  'Rate-limit',
  'Block source',
  'Release block',
];

export const MitigationCenterTab: React.FC<MitigationCenterTabProps> = ({
  snapshot,
  onDecideMitigation,
  onApproveAll,
  onReleaseBlock,
  onLaunchAttack,
}) => {
  const [actionOverrides, setActionOverrides] = useState<
    Record<string, MitigationActionType>
  >({});
  const [selectedRuleMitId, setSelectedRuleMitId] = useState<string | null>(null);

  const pendingMitigations = snapshot.mitigations.filter(
    (m) => m.status === 'Pending'
  );
  const blockedHosts = snapshot.hosts.filter((h) => h.status === 'blocked');

  const activeRuleMit: MitigationAction | undefined =
    snapshot.mitigations.find((m) => m.id === selectedRuleMitId) ??
    pendingMitigations[0] ??
    snapshot.mitigations[0];

  const previewAction = activeRuleMit
    ? actionOverrides[activeRuleMit.id] ?? activeRuleMit.selectedAction
    : 'Block source';

  const previewRule = activeRuleMit
    ? buildRyuFlowRule(
        previewAction,
        activeRuleMit.sourceIp,
        activeRuleMit.targetIp,
        activeRuleMit.switchId
      )
    : buildRyuFlowRule('Block source', '10.0.0.5', '10.0.0.3', 's2');

  return (
    <div className="space-y-6">
      {/* Risk-Tiered Policy + Closed-Loop Verification Banner */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="lg:col-span-7 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <h2 className="text-base font-semibold text-white">
            Risk-Tiered Mitigation Policy
          </h2>
          <p className="mt-1 text-xs text-[#B5B5B5]">
            Human-in-the-loop admin approval prevents false-positive service disruption on high-severity drops.
          </p>
          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
            <div className="rounded-xl border border-[#145943]/60 bg-[#0A1A14] p-3">
              <p className="font-semibold text-[#3BB78F]">Low Risk (0–39)</p>
              <p className="mt-1 text-white">Action: Monitor</p>
              <p className="mt-0.5 text-[#B5B5B5]">Mirror flow telemetry to controller</p>
            </div>
            <div className="rounded-xl border border-[#2C2C2C] bg-[#111111] p-3">
              <p className="font-semibold text-white">Medium Risk (40–69)</p>
              <p className="mt-1 text-white">Action: Rate-limit</p>
              <p className="mt-0.5 text-[#B5B5B5]">Attach OpenFlow Meter Band #10</p>
            </div>
            <div className="rounded-xl border border-[#8F162B]/70 bg-[#19090D] p-3">
              <p className="font-semibold text-[#D93852]">High / Critical (70–100)</p>
              <p className="mt-1 text-white">Action: Block source</p>
              <p className="mt-0.5 text-[#B5B5B5]">Priority 40000 drop rule after approval</p>
            </div>
          </div>
        </div>

        {/* Closed-Loop Verification Status */}
        <div
          className={`lg:col-span-5 rounded-2xl border p-5 flex flex-col justify-between ${
            snapshot.lifecycleState === 'Verified'
              ? 'border-[#3BB78F] bg-[#091B14] glow-green'
              : snapshot.lifecycleState === 'Mitigating'
              ? 'border-[#2E2E2E] bg-[#111111]'
              : pendingMitigations.length > 0
              ? 'border-[#D93852] bg-[#180A0D] glow-red'
              : 'border-[#1F1F1F] bg-[#0A0A0A]'
          }`}
        >
          <div className="flex items-start justify-between gap-2">
            <div>
              <p className="text-xs font-medium text-[#B5B5B5]">
                Closed-Loop Verification Status
              </p>
              <h3
                className={`mt-1.5 text-lg font-bold ${
                  snapshot.lifecycleState === 'Verified'
                    ? 'text-[#3BB78F]'
                    : pendingMitigations.length > 0
                    ? 'text-[#D93852]'
                    : 'text-white'
                }`}
              >
                {snapshot.lifecycleState === 'Verified'
                  ? 'Mitigation Verified'
                  : snapshot.lifecycleState === 'Mitigating'
                  ? 'Verifying Target Traffic Drop...'
                  : pendingMitigations.length > 0
                  ? `${pendingMitigations.length} Action${pendingMitigations.length > 1 ? 's' : ''} Awaiting Approval`
                  : 'Standby — Network Secure'}
              </h3>
            </div>
            {snapshot.lifecycleState === 'Verified' ? (
              <ShieldCheck className="h-6 w-6 text-[#3BB78F]" />
            ) : pendingMitigations.length > 0 ? (
              <ShieldAlert className="h-6 w-6 text-[#D93852]" />
            ) : (
              <ShieldCheck className="h-6 w-6 text-[#B5B5B5]" />
            )}
          </div>

          <p className="mt-2 text-xs leading-relaxed text-[#B5B5B5]">
            {snapshot.lifecycleState === 'Verified'
              ? 'Simulated Ryu drop/meter rules confirmed. Target host packet rate returned to nominal baseline (< 250 pps).'
              : snapshot.lifecycleState === 'Mitigating'
              ? 'OpenFlow flow entries pushed to switches. Monitoring post-mitigation decay window...'
              : pendingMitigations.length > 0
              ? 'Review recommended actions below and approve to deploy simulated Ryu OpenFlow rules.'
              : 'No pending mitigation approvals. Trigger an attack simulation to test closed-loop enforcement.'}
          </p>

          {pendingMitigations.length > 0 && (
            <button
              type="button"
              onClick={() => {
                onApproveAll(actionOverrides);
                setActionOverrides({});
              }}
              className="mt-4 inline-flex w-full items-center justify-center gap-2 rounded-xl border border-[#3BB78F] bg-[#145943] px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#3BB78F]"
            >
              <CheckCircle2 className="h-4 w-4" />
              Approve All Pending ({pendingMitigations.length})
            </button>
          )}
        </div>
      </div>

      {/* Main Split: Approval Workflow Queue + Ryu OpenFlow Rule Preview */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
        {/* Approval Queue */}
        <div className="xl:col-span-7 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-white">
                Admin Approval Workflow Queue
              </h2>
              <p className="text-xs text-[#B5B5B5]">
                Alert → Recommended Action → Approve / Reject → Simulated Ryu Enforcement
              </p>
            </div>
          </div>

          {snapshot.mitigations.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-xl border border-[#1A1A1A] bg-[#070707] py-12 px-4 text-center">
              <ShieldCheck className="h-8 w-8 text-[#3BB78F]" />
              <p className="mt-3 text-sm font-semibold text-white">
                No Pending or Executed Mitigations
              </p>
              <p className="mt-1 max-w-sm text-xs text-[#B5B5B5]">
                Launch a simulated attack to generate risk-tiered mitigation proposals for admin review.
              </p>
              <button
                type="button"
                onClick={() => onLaunchAttack('ddos')}
                className="mt-4 rounded-xl border border-[#D93852] bg-[#8F162B] px-4 py-2 text-xs font-semibold text-white hover:bg-[#D93852]"
              >
                Launch DDoS Simulation
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              {snapshot.mitigations.map((mit) => {
                const chosen = actionOverrides[mit.id] ?? mit.selectedAction;
                const isPending = mit.status === 'Pending';
                const isSelected = activeRuleMit?.id === mit.id;

                return (
                  <div
                    key={mit.id}
                    onClick={() => setSelectedRuleMitId(mit.id)}
                    className={`cursor-pointer rounded-xl border p-4 transition-colors ${
                      isSelected
                        ? 'border-[#3BB78F] bg-[#101614]'
                        : 'border-[#1E1E1E] bg-[#111111] hover:border-[#333333]'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-mono font-semibold text-white">
                          {mit.sourceIp} → {mit.targetIp}
                        </span>
                        <span className="text-[#555555]">·</span>
                        <span className="font-mono text-[#B5B5B5]">
                          {mit.switchId} (DPID {mit.switchDpid})
                        </span>
                        <span className="text-[#555555]">·</span>
                        <span
                          className={`font-mono font-semibold tabular-nums ${
                            mit.riskScore >= 70 ? 'text-[#D93852]' : 'text-[#3BB78F]'
                          }`}
                        >
                          Risk {mit.riskScore} ({mit.tier} Tier)
                        </span>
                      </div>

                      <span
                        className={`rounded-md border px-2 py-0.5 text-xs font-semibold ${
                          mit.status === 'Verified'
                            ? 'border-[#3BB78F] bg-[#145943]/20 text-[#3BB78F]'
                            : mit.status === 'Pending'
                            ? 'border-[#D93852] bg-[#8F162B]/25 text-[#D93852]'
                            : 'border-[#333333] bg-[#181818] text-[#B5B5B5]'
                        }`}
                      >
                        {mit.status === 'Verified' ? 'Mitigation Verified' : mit.status}
                      </span>
                    </div>

                    <div className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                      <div className="flex items-center gap-2 text-xs">
                        <label
                          htmlFor={`action-${mit.id}`}
                          className="text-[#B5B5B5] whitespace-nowrap"
                        >
                          Action:
                        </label>
                        <select
                          id={`action-${mit.id}`}
                          value={chosen}
                          disabled={!isPending}
                          onClick={(e) => e.stopPropagation()}
                          onChange={(e) =>
                            setActionOverrides((prev) => ({
                              ...prev,
                              [mit.id]: e.target.value as MitigationActionType,
                            }))
                          }
                          className="h-8 rounded-lg border border-[#2B2B2B] bg-[#0A0A0A] px-2.5 text-xs text-white focus:border-[#3BB78F] focus:outline-none disabled:opacity-70"
                        >
                          {ACTION_OPTIONS.map((opt) => (
                            <option key={opt} value={opt}>
                              {opt}
                              {opt === mit.recommendedAction ? ' (Recommended)' : ''}
                            </option>
                          ))}
                        </select>
                      </div>

                      {isPending ? (
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onDecideMitigation(mit.id, 'approve', chosen);
                            }}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-[#3BB78F] bg-[#145943] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#3BB78F] whitespace-nowrap shrink-0"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            Approve
                          </button>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onDecideMitigation(mit.id, 'reject');
                            }}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-[#451822] bg-[#1E0A0F] px-3 py-1.5 text-xs font-semibold text-[#D93852] hover:border-[#D93852] whitespace-nowrap shrink-0"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                            Reject
                          </button>
                        </div>
                      ) : mit.status === 'Rejected' ? (
                        <span className="font-mono text-xs text-[#B5B5B5]">
                          Dismissed — flow table unchanged
                        </span>
                      ) : (
                        <span className="font-mono text-xs tabular-nums text-[#B5B5B5]">
                          Before: {mit.beforePps} pps → After: {mit.afterPps} pps
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Column: Simulated Ryu OpenFlow Rule + Blocked Hosts */}
        <div className="xl:col-span-5 space-y-5">
          <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
            <div className="flex items-center justify-between border-b border-[#1F1F1F] pb-3">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-[#3BB78F]" />
                <h3 className="text-sm font-semibold text-white">
                  Simulated Ryu OpenFlow 1.3 Rule
                </h3>
              </div>
              <span className="font-mono text-xs text-[#3BB78F]">
                {previewRule.method} {previewRule.endpoint}
              </span>
            </div>

            <p className="mt-3 text-xs text-[#B5B5B5]">
              Preview of the <code className="text-white">ryu.app.ofctl_rest</code> JSON flow entry generated for action{' '}
              <span className="font-semibold text-white">{previewAction}</span>:
            </p>

            <pre className="mt-3 overflow-x-auto rounded-xl border border-[#1E1E1E] bg-[#050505] p-4 font-mono text-xs leading-relaxed text-[#3BB78F]">
              {JSON.stringify(previewRule.payload, null, 2)}
            </pre>
          </div>

          {/* Blocked Hosts Management */}
          <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
            <h3 className="text-sm font-semibold text-white">
              Currently Blocked Hosts ({blockedHosts.length})
            </h3>
            <p className="mt-1 text-xs text-[#B5B5B5]">
              Hosts isolated by priority-40000 OpenFlow drop rules. Release block when cleared.
            </p>

            {blockedHosts.length === 0 ? (
              <p className="mt-4 rounded-xl border border-[#1A1A1A] bg-[#070707] p-4 text-xs text-[#B5B5B5]">
                No hosts are currently blocked.
              </p>
            ) : (
              <div className="mt-3 space-y-2.5">
                {blockedHosts.map((host) => (
                  <div
                    key={host.id}
                    className="flex items-center justify-between rounded-xl border border-[#451822] bg-[#180A0D] px-3.5 py-2.5"
                  >
                    <div>
                      <p className="font-mono text-xs font-semibold text-white">
                        {host.id} · {host.ip}
                      </p>
                      <p className="font-mono text-[11px] text-[#B5B5B5]">
                        {host.switchId}:eth{host.switchPort} · 0 pps (Dropped)
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onReleaseBlock(host.id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[#145943] bg-[#0A1E17] px-3 py-1.5 text-xs font-semibold text-[#3BB78F] hover:bg-[#145943] hover:text-white whitespace-nowrap shrink-0"
                    >
                      <Unlock className="h-3.5 w-3.5" />
                      Release Block
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
