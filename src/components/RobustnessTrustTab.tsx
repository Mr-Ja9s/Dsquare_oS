import React, { useEffect, useRef, useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import {
  AdversarialTestResult,
  AttackMode,
  SimulationSnapshot,
} from '../types/sdn';
import {
  CLEAN_VS_ADVERSARIAL_COMPARISON,
  runAdversarialSelfTest,
} from '../services/mockSdnService';
import { ShieldAlert, ShieldCheck, FlaskConical, Loader2 } from 'lucide-react';

interface RobustnessTrustTabProps {
  snapshot: SimulationSnapshot;
  onLaunchAttack: (mode: AttackMode) => void;
  onNotify: (title: string, message: string, variant: 'safe' | 'danger' | 'neutral') => void;
}

export const RobustnessTrustTab: React.FC<RobustnessTrustTabProps> = ({
  snapshot,
  onLaunchAttack,
  onNotify,
}) => {
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<AdversarialTestResult | null>(null);
  const testTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (testTimerRef.current !== null) {
        window.clearTimeout(testTimerRef.current);
      }
    };
  }, []);

  const spoofedHosts = snapshot.hosts.filter((h) => h.spoofingDetected);
  const avgTrust =
    snapshot.hosts.length > 0
      ? Math.round(
          snapshot.hosts.reduce((sum, h) => sum + h.trustScore, 0) /
            snapshot.hosts.length
        )
      : 100;

  const handleRunAdversarialTest = () => {
    if (testing) return;
    setTesting(true);
    testTimerRef.current = window.setTimeout(() => {
      testTimerRef.current = null;
      const result = runAdversarialSelfTest();
      setTestResult(result);
      setTesting(false);
      onNotify(
        'Adversarial Self-Test Completed',
        `Proposed GNN retained ${result.proposedAdvAcc}% accuracy vs ${result.baselineAdvAcc}% for baseline GNN under simulated evasion traffic.`,
        'safe'
      );
    }, 900);
  };

  return (
    <div className="space-y-6">
      {/* Top Status & Self-Test Strip */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div
          className={`rounded-2xl border p-5 ${
            spoofedHosts.length > 0
              ? 'border-[#D93852] bg-[#180A0D] glow-red'
              : 'border-[#145943]/70 bg-[#0A1A14]'
          }`}
        >
          <div className="flex items-center justify-between">
            <p className="text-xs font-medium text-[#B5B5B5]">
              Spoofing Detection Indicator
            </p>
            {spoofedHosts.length > 0 ? (
              <ShieldAlert className="h-4 w-4 text-[#D93852]" />
            ) : (
              <ShieldCheck className="h-4 w-4 text-[#3BB78F]" />
            )}
          </div>
          <p
            className={`mt-2 text-lg font-bold ${
              spoofedHosts.length > 0 ? 'text-[#D93852]' : 'text-[#3BB78F]'
            }`}
          >
            {spoofedHosts.length > 0
              ? `${spoofedHosts.length} Spoofing Violation${spoofedHosts.length > 1 ? 's' : ''} Active`
              : 'All IP–MAC–Port Bindings Verified'}
          </p>
          <p className="mt-1 text-xs text-[#B5B5B5]">
            {spoofedHosts.length > 0
              ? `Mismatched MAC / switch port observed on ${spoofedHosts
                  .map((h) => h.ip)
                  .join(', ')}.`
              : `Continuous OpenFlow port-binding inspection active across ${snapshot.switches
                  .map((s) => s.id)
                  .join(', ')}.`}
          </p>
        </div>

        <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <p className="text-xs font-medium text-[#B5B5B5]">
            Mean Network Trust Score
          </p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-white">
            {avgTrust} / 100
          </p>
          <p className="mt-1 text-xs text-[#B5B5B5]">
            Weighted host identity + edge behavioral consistency score
          </p>
        </div>

        <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5 flex flex-col justify-between">
          <div>
            <p className="text-xs font-medium text-[#B5B5B5]">
              Adversarial Evasion Resilience
            </p>
            <p className="mt-1 text-xs text-[#B5B5B5]">
              Test baseline GNN vs robustly trained TopoGuard GNN under PGD perturbation.
            </p>
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={handleRunAdversarialTest}
              disabled={testing}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#3BB78F] bg-[#145943] px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#3BB78F] disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              {testing ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <FlaskConical className="h-3.5 w-3.5" />
              )}
              {testing ? 'Running Evasion Test...' : 'Adversarial Self-Test'}
            </button>
            <button
              type="button"
              onClick={() => onLaunchAttack('spoofing')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#451822] bg-[#180A0D] px-3 py-2 text-xs font-semibold text-white hover:border-[#D93852] whitespace-nowrap shrink-0"
            >
              Trigger Spoofing Test
            </button>
          </div>
        </div>
      </div>

      {/* Adversarial Self-Test Result Drawer / Card */}
      {testResult && (
        <div className="rounded-2xl border border-[#145943] bg-[#091913] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1D4033] pb-3">
            <div>
              <h3 className="text-sm font-semibold text-white">
                Adversarial Self-Test Results (Simulated Evasion Traffic)
              </h3>
              <p className="text-xs text-[#B5B5B5]">
                Strategy: {testResult.evasionStrategy} · Budget: {testResult.perturbationBudget}
              </p>
            </div>
            <span className="font-mono text-xs text-[#3BB78F] tabular-nums">
              Evaluated at {testResult.ranAt}
            </span>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-[#1E1E1E] bg-[#0A0A0A] p-3.5">
              <p className="text-xs text-[#B5B5B5]">Baseline GNN (Before Robust Training)</p>
              <p className="mt-1.5 font-mono text-xl font-bold tabular-nums text-[#D93852]">
                {testResult.baselineAdvAcc}%
              </p>
              <p className="mt-0.5 text-[11px] text-[#B5B5B5]">
                Dropped {(testResult.baselineCleanAcc - testResult.baselineAdvAcc).toFixed(1)}% from clean
              </p>
            </div>

            <div className="rounded-xl border border-[#145943] bg-[#0A0A0A] p-3.5">
              <p className="text-xs text-[#B5B5B5]">Proposed GNN (After Robust Training)</p>
              <p className="mt-1.5 font-mono text-xl font-bold tabular-nums text-[#3BB78F]">
                {testResult.proposedAdvAcc}%
              </p>
              <p className="mt-0.5 text-[11px] text-[#B5B5B5]">
                Only {(testResult.proposedCleanAcc - testResult.proposedAdvAcc).toFixed(1)}% degradation
              </p>
            </div>

            <div className="rounded-xl border border-[#1E1E1E] bg-[#0A0A0A] p-3.5">
              <p className="text-xs text-[#B5B5B5]">Evasion Flows Blocked</p>
              <p className="mt-1.5 font-mono text-xl font-bold tabular-nums text-white">
                {testResult.evasionBlockedRate}%
              </p>
              <p className="mt-0.5 text-[11px] text-[#B5B5B5]">
                Adversarial training + edge trust weighting
              </p>
            </div>

            <div className="rounded-xl border border-[#1E1E1E] bg-[#0A0A0A] p-3.5">
              <p className="text-xs text-[#B5B5B5]">Spoofed Binding Catch Rate</p>
              <p className="mt-1.5 font-mono text-xl font-bold tabular-nums text-[#3BB78F]">
                {testResult.spoofingCatchRate}%
              </p>
              <p className="mt-0.5 text-[11px] text-[#B5B5B5]">
                OpenFlow IP–MAC–Port cross-check
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Split: IP-MAC-Port Trust Table + Clean vs Adversarial Bar Chart */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
        <div className="xl:col-span-7 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-white">
              Host &amp; Edge IP–MAC–Port Consistency Table
            </h2>
            <p className="text-xs text-[#B5B5B5]">
              Dynamic trust scoring used to weight graph message-passing edges in TopoGuard-SDN
            </p>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[600px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1F1F1F] text-[#B5B5B5]">
                  <th className="py-2.5 pr-3 font-semibold">Host / IP</th>
                  <th className="py-2.5 px-2 font-semibold">Observed MAC</th>
                  <th className="py-2.5 px-2 font-semibold">Switch Port</th>
                  <th className="py-2.5 px-2 font-semibold">Consistency</th>
                  <th className="py-2.5 pl-3 text-right font-semibold">Trust Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#171717]">
                {snapshot.hosts.map((h) => {
                  const mismatch = h.spoofingDetected;
                  return (
                    <tr
                      key={h.id}
                      className={
                        mismatch ? 'bg-[#1A0A0E]' : 'hover:bg-[#111111]'
                      }
                    >
                      <td className="py-2.5 pr-3 font-mono text-white">
                        {h.id} · {h.ip}
                      </td>
                      <td
                        className={`py-2.5 px-2 font-mono ${
                          mismatch ? 'text-[#D93852] font-semibold' : 'text-[#B5B5B5]'
                        }`}
                      >
                        {h.mac}
                      </td>
                      <td className="py-2.5 px-2 font-mono text-white">
                        {h.switchId}:eth{h.switchPort}
                      </td>
                      <td className="py-2.5 px-2">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 font-semibold ${
                            mismatch
                              ? 'border-[#D93852] bg-[#8F162B]/25 text-[#D93852]'
                              : 'border-[#145943] bg-[#145943]/15 text-[#3BB78F]'
                          }`}
                        >
                          {mismatch ? 'Spoofing Detected' : 'Verified'}
                        </span>
                      </td>
                      <td className="py-2.5 pl-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <div className="h-1.5 w-16 overflow-hidden rounded-full bg-[#1C1C1C]">
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${h.trustScore}%`,
                                backgroundColor:
                                  h.trustScore < 55 ? '#D93852' : '#3BB78F',
                              }}
                            />
                          </div>
                          <span className="font-mono tabular-nums font-semibold text-white w-7 text-right">
                            {h.trustScore}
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

        {/* Clean vs Adversarial Accuracy Chart */}
        <div className="xl:col-span-5 min-w-0 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-white">
              Clean vs Adversarial Accuracy (Simulated)
            </h2>
            <p className="text-xs text-[#B5B5B5]">
              Baseline Plain GCN vs Proposed Trust-Weighted Robust GNN across evasion vectors
            </p>
          </div>

          <div className="h-[310px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={CLEAN_VS_ADVERSARIAL_COMPARISON}
                margin={{ top: 10, right: 12, left: -12, bottom: 20 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#181818" />
                <XAxis
                  dataKey="metric"
                  stroke="#B5B5B5"
                  fontSize={10}
                  interval={0}
                  angle={-14}
                  textAnchor="end"
                  height={48}
                />
                <YAxis
                  domain={[50, 100]}
                  stroke="#777777"
                  fontSize={11}
                  unit="%"
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#111111',
                    border: '1px solid #2A2A2A',
                    borderRadius: '10px',
                    fontSize: '12px',
                    color: '#FFFFFF',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '11px', color: '#B5B5B5' }} />
                <Bar
                  dataKey="baselineGnn"
                  name="Baseline GNN (%)"
                  fill="#8F162B"
                  radius={[5, 5, 0, 0]}
                  barSize={18}
                />
                <Bar
                  dataKey="proposedGnn"
                  name="Proposed Robust GNN (%)"
                  fill="#3BB78F"
                  radius={[5, 5, 0, 0]}
                  barSize={18}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
};
