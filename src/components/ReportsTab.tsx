import React from 'react';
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
import { Download, Printer, ShieldCheck } from 'lucide-react';
import { SimulationSnapshot } from '../types/sdn';
import { buildReportJsonPayload } from '../services/mockSdnService';
import { ExperimentLedgerSection } from './ExperimentLedgerSection';

interface ReportsTabProps {
  snapshot: SimulationSnapshot;
  onNotify: (title: string, message: string, variant: 'safe' | 'danger' | 'neutral') => void;
}

export const ReportsTab: React.FC<ReportsTabProps> = ({ snapshot, onNotify }) => {
  const handleDownloadJson = () => {
    const payload = buildReportJsonPayload(snapshot);
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `topoguard-sdn-report-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);

    onNotify(
      'JSON Report Exported',
      'Downloaded simulated incident summary, alerts, and Ryu mitigation log as JSON.',
      'safe'
    );
  };

  const handlePrintPdf = () => {
    window.print();
    onNotify(
      'PDF Print Dialog Opened',
      'Select "Save as PDF" in your browser print dialog to export the formatted incident report.',
      'neutral'
    );
  };

  const beforeAfterData = snapshot.incidents.map((inc) => ({
    name: inc.id.replace(/^INC-\d{4}-/, '#'),
    peakPps: inc.peakPps,
    postMitigationPps: inc.postMitigationPps,
  }));

  const verifiedCount = snapshot.incidents.filter((i) => i.status === 'Verified').length;

  return (
    <div className="space-y-6">
      {/* Header + Export Controls */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-white">
              Security Incident Reports &amp; Mitigation Analytics
            </h2>
            <p className="mt-1 text-xs text-[#B5B5B5]">
              Exportable timeline, attack summary, and before/after mitigation charts (Simulation Mode)
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 no-print">
            <button
              type="button"
              onClick={handleDownloadJson}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#3BB78F] bg-[#145943] px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#3BB78F] whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" />
              Download Report (JSON)
            </button>
            <button
              type="button"
              onClick={handlePrintPdf}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#2B2B2B] bg-[#111111] px-4 py-2 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F] whitespace-nowrap shrink-0"
            >
              <Printer className="h-3.5 w-3.5" />
              Export PDF Report
            </button>
          </div>
        </div>
      </div>

      {/* Summary KPIs */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <p className="text-xs text-[#B5B5B5]">Recorded Incidents</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-white">
            {snapshot.incidents.length}
          </p>
          <p className="mt-1 text-xs text-[#B5B5B5]">Current simulated session log</p>
        </div>
        <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <p className="text-xs text-[#B5B5B5]">Verified Mitigations</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-[#3BB78F]">
            {verifiedCount}
          </p>
          <p className="mt-1 text-xs text-[#B5B5B5]">Closed-loop traffic recovery confirmed</p>
        </div>
        <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
          <p className="text-xs text-[#B5B5B5]">Total OpenFlow Rules Pushed</p>
          <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-white">
            {snapshot.controller.flowRulesInstalled}
          </p>
          <p className="mt-1 text-xs text-[#B5B5B5]">Simulated Ryu controller flow table</p>
        </div>
      </div>

      {/* Before / After Mitigation Chart */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <div className="mb-4">
          <h3 className="text-base font-semibold text-white">
            Before vs After Mitigation Traffic Volume (pps)
          </h3>
          <p className="text-xs text-[#B5B5B5]">
            Peak aggregate packets/sec during attack compared with post-mitigation baseline recovery
          </p>
        </div>

        <div className="h-65 w-full min-w-0">
          {beforeAfterData.length === 0 ? (
            <div className="flex h-full items-center justify-center rounded-xl border border-[#1A1A1A] bg-[#070707] text-xs text-[#B5B5B5]">
              No recorded incidents yet.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={beforeAfterData}
              margin={{ top: 8, right: 16, left: 0, bottom: 0 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#181818" />
              <XAxis dataKey="name" stroke="#B5B5B5" fontSize={11} />
              <YAxis stroke="#777777" fontSize={11} />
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
                dataKey="peakPps"
                name="Peak Attack Traffic (pps)"
                fill="#D93852"
                radius={[6, 6, 0, 0]}
                barSize={28}
              />
              <Bar
                dataKey="postMitigationPps"
                name="After Mitigation (pps)"
                fill="#3BB78F"
                radius={[6, 6, 0, 0]}
                barSize={28}
              />
            </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Incident Timeline Table */}
      <div className="rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
        <h3 className="text-base font-semibold text-white">Incident Timeline</h3>
        <p className="mt-1 text-xs text-[#B5B5B5]">
          Chronological summary of detected threats, affected targets, and enforced OpenFlow mitigations
        </p>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full min-w-185 border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#1F1F1F] text-[#B5B5B5]">
                <th className="py-3 pr-3 font-semibold">Incident ID</th>
                <th className="py-3 px-3 font-semibold">Attack Vector</th>
                <th className="py-3 px-3 font-semibold">Target IP</th>
                <th className="py-3 px-3 font-semibold">Sources</th>
                <th className="py-3 px-3 text-right font-semibold">Peak Risk</th>
                <th className="py-3 px-3 font-semibold">Action Taken</th>
                <th className="py-3 pl-3 text-right font-semibold">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#171717]">
              {snapshot.incidents.map((inc) => (
                <tr key={inc.id} className="hover:bg-[#111111]">
                  <td className="py-3 pr-3 font-mono text-white">
                    <div>{inc.id}</div>
                    <div className="text-[11px] text-[#B5B5B5]">
                      {inc.startedAt}
                      {inc.resolvedAt ? ` → ${inc.resolvedAt}` : ''}
                    </div>
                  </td>
                  <td className="py-3 px-3 font-medium text-white">
                    {inc.attackLabel}
                  </td>
                  <td className="py-3 px-3 font-mono text-white">{inc.targetIp}</td>
                  <td className="py-3 px-3 font-mono text-[#B5B5B5]">
                    {inc.sourceIps.join(', ')}
                  </td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums font-semibold text-[#D93852]">
                    {inc.peakRiskScore}/100
                  </td>
                  <td className="py-3 px-3 text-[#B5B5B5]">{inc.actionTaken}</td>
                  <td className="py-3 pl-3 text-right">
                    <span
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-semibold ${
                        inc.status === 'Verified'
                          ? 'border-[#145943] bg-[#145943]/20 text-[#3BB78F]'
                          : 'border-[#D93852] bg-[#8F162B]/20 text-[#D93852]'
                      }`}
                    >
                      {inc.status === 'Verified' && <ShieldCheck className="h-3 w-3" />}
                      {inc.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Reproducible Stage B/C Experiment Ledger (FastAPI Backend) */}
      <ExperimentLedgerSection onNotify={onNotify} />
    </div>
  );
};
