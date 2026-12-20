import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Download,
  FlaskConical,
  Play,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  ExperimentMetricMeanStd,
  ExperimentRunDetail,
  ExperimentRunSummary,
} from '../types/sdn';
import {
  fetchExperimentRunDetail,
  fetchExperimentRuns,
  getDefaultExperimentsApiBase,
  triggerExperimentRun,
} from '../services/experimentsApi';

interface ExperimentLedgerSectionProps {
  onNotify: (title: string, message: string, variant: 'safe' | 'danger' | 'neutral') => void;
}

function fmtMeanStd(metric?: ExperimentMetricMeanStd): string {
  if (!metric || metric.mean === null || metric.mean === undefined) return 'N/A';
  const stdVal = metric.std ?? 0;
  return `${(metric.mean * 100).toFixed(1)}% ± ${(stdVal * 100).toFixed(1)}%`;
}

function fmtLatency(metric?: ExperimentMetricMeanStd): string {
  if (!metric || metric.mean === null || metric.mean === undefined) return 'N/A';
  return `${metric.mean.toFixed(2)} ms`;
}

export const ExperimentLedgerSection: React.FC<ExperimentLedgerSectionProps> = ({ onNotify }) => {
  const [apiBase, setApiBase] = useState<string>(() => getDefaultExperimentsApiBase());
  const [runs, setRuns] = useState<ExperimentRunSummary[]>([]);
  const [selectedDetail, setSelectedDetail] = useState<ExperimentRunDetail | null>(null);
  const [loadingRuns, setLoadingRuns] = useState<boolean>(false);
  const [runningExp, setRunningExp] = useState<boolean>(false);
  const [backendError, setBackendError] = useState<string | null>(null);

  const [topologyId, setTopologyId] = useState<'small' | 'medium'>('small');
  const [seedInput, setSeedInput] = useState<number>(42);
  const [windowsInput, setWindowsInput] = useState<number>(24);

  const loadRuns = useCallback(
    async (baseUrl: string) => {
      if (!baseUrl.trim()) {
        setBackendError(
          'Enter your FastAPI backend URL (e.g. https://<your-service>.onrender.com or http://localhost:8000) to inspect live Stage B/C experiment runs.'
        );
        setRuns([]);
        setSelectedDetail(null);
        return;
      }
      setLoadingRuns(true);
      setBackendError(null);
      try {
        const list = await fetchExperimentRuns(baseUrl);
        setRuns(list);
        if (list.length > 0) {
          const detail = await fetchExperimentRunDetail(baseUrl, list[0].run_id);
          setSelectedDetail(detail);
        } else {
          setSelectedDetail(null);
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unable to reach FastAPI backend.';
        setBackendError(message);
        setRuns([]);
        setSelectedDetail(null);
      } finally {
        setLoadingRuns(false);
      }
    },
    []
  );

  useEffect(() => {
    if (apiBase.trim()) {
      void loadRuns(apiBase);
    }
  }, [apiBase, loadRuns]);

  const handleSelectRun = async (runId: string) => {
    try {
      const detail = await fetchExperimentRunDetail(apiBase, runId);
      setSelectedDetail(detail);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to load run details.';
      onNotify('Experiment Load Error', msg, 'danger');
    }
  };

  const handleTriggerRun = async () => {
    if (!apiBase.trim()) {
      onNotify(
        'Backend URL Required',
        'Set your FastAPI backend URL first (e.g. http://localhost:8000 or Render URL).',
        'neutral'
      );
      return;
    }
    setRunningExp(true);
    setBackendError(null);
    try {
      const detail = await triggerExperimentRun(apiBase, {
        topology_id: topologyId,
        seed: seedInput,
        num_windows: windowsInput,
        run_stage_c: true,
        eval_seeds: [seedInput, seedInput + 1000],
      });
      setSelectedDetail(detail);
      const list = await fetchExperimentRuns(apiBase);
      setRuns(list);
      onNotify(
        'Stage B + C Run Completed',
        `Saved reproducible synthetic run (${topologyId} topology, seed ${seedInput}) with validation & baseline benchmarks.`,
        'safe'
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to execute experiment.';
      setBackendError(msg);
      onNotify('Experiment Run Failed', msg, 'danger');
    } finally {
      setRunningExp(false);
    }
  };

  const handleExportSelected = () => {
    if (!selectedDetail) return;
    const blob = new Blob([JSON.stringify(selectedDetail, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const runId = String(selectedDetail.manifest?.run_id || 'experiment');
    link.href = url;
    link.download = `topoguard-${runId}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const evalSummary = selectedDetail?.evaluation_summary ?? null;
  const manifestObj = selectedDetail?.manifest ?? null;
  const provenance = (manifestObj?.data_provenance as Record<string, number> | undefined) ?? {};

  return (
    <div className="space-y-4 rounded-2xl border border-[#1F1F1F] bg-[#0A0A0A] p-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2">
            <FlaskConical className="h-4 w-4 text-[#3BB78F]" />
            <h3 className="text-base font-semibold text-white">
              Reproducible Stage B &amp; C Experiment Ledger (FastAPI Backend)
            </h3>
          </div>
          <p className="mt-1 text-xs text-[#B5B5B5]">
            Inspect verified manifests, provenance counts, and multi-seed baseline/robustness evaluations from{' '}
            <span className="font-mono text-white">topoguard/data/runs/</span>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 no-print">
          {selectedDetail && (
            <button
              type="button"
              onClick={handleExportSelected}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#2B2B2B] bg-[#111111] px-3 py-2 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F]"
            >
              <Download className="h-3.5 w-3.5" />
              Export Run JSON
            </button>
          )}
          <button
            type="button"
            onClick={() => void loadRuns(apiBase)}
            disabled={loadingRuns}
            className="inline-flex items-center gap-1.5 rounded-xl border border-[#2B2B2B] bg-[#111111] px-3 py-2 text-xs font-semibold text-white transition-colors hover:border-[#3BB78F] disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingRuns ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Backend Endpoint & Run Launcher */}
      <div className="grid grid-cols-1 gap-3 rounded-xl border border-[#1A1A1A] bg-[#070707] p-4 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <label className="block text-[11px] font-medium text-[#B5B5B5]">
            FastAPI Backend URL (Local or Render)
          </label>
          <input
            type="url"
            value={apiBase}
            onChange={(e) => setApiBase(e.target.value)}
            placeholder="https://your-topoguard-api.onrender.com or http://localhost:8000"
            className="mt-1 w-full rounded-lg border border-[#262626] bg-[#111111] px-3 py-2 font-mono text-xs text-white placeholder-[#666666] focus:border-[#3BB78F] focus:outline-none"
          />
        </div>

        <div className="lg:col-span-2">
          <label className="block text-[11px] font-medium text-[#B5B5B5]">Topology</label>
          <select
            value={topologyId}
            onChange={(e) => setTopologyId(e.target.value as 'small' | 'medium')}
            className="mt-1 w-full rounded-lg border border-[#262626] bg-[#111111] px-2.5 py-2 text-xs text-white focus:border-[#3BB78F] focus:outline-none"
          >
            <option value="small">Small (3 switches)</option>
            <option value="medium">Medium (4 switches)</option>
          </select>
        </div>

        <div className="lg:col-span-1">
          <label className="block text-[11px] font-medium text-[#B5B5B5]">Seed</label>
          <input
            type="number"
            min={0}
            max={999999}
            value={seedInput}
            onChange={(e) => setSeedInput(Math.max(0, Number(e.target.value) || 0))}
            className="mt-1 w-full rounded-lg border border-[#262626] bg-[#111111] px-2.5 py-2 font-mono text-xs text-white focus:border-[#3BB78F] focus:outline-none"
          />
        </div>

        <div className="lg:col-span-1">
          <label className="block text-[11px] font-medium text-[#B5B5B5]">Windows</label>
          <input
            type="number"
            min={8}
            max={120}
            value={windowsInput}
            onChange={(e) => setWindowsInput(Math.min(120, Math.max(8, Number(e.target.value) || 24)))}
            className="mt-1 w-full rounded-lg border border-[#262626] bg-[#111111] px-2.5 py-2 font-mono text-xs text-white focus:border-[#3BB78F] focus:outline-none"
          />
        </div>

        <div className="flex items-end lg:col-span-3">
          <button
            type="button"
            onClick={handleTriggerRun}
            disabled={runningExp}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-[#3BB78F] bg-[#145943] px-3 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#3BB78F] disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {runningExp ? 'Running Stage B + C...' : 'Run Offline Synthetic Eval'}
          </button>
        </div>
      </div>

      {backendError && (
        <div className="rounded-xl border border-[#2A2A2A] bg-[#111111] p-3.5 text-xs text-[#B5B5B5]">
          <div className="flex items-start gap-2">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#D93852]" />
            <div>
              <p className="font-medium text-white">FastAPI Experiment Ledger Not Connected</p>
              <p className="mt-1">{backendError}</p>
              <p className="mt-1.5 font-mono text-[11px] text-[#3BB78F]">
                CLI: cd topoguard &amp;&amp; python -m experiments.run_experiments --config experiments/configs/small.yaml
              </p>
            </div>
          </div>
        </div>
      )}

      {runs.length > 0 && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          {/* Runs List */}
          <div className="space-y-2 lg:col-span-4">
            <p className="text-xs font-semibold text-white">Recorded Runs ({runs.length})</p>
            <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
              {runs.map((run) => {
                const isSelected = String(manifestObj?.run_id || '') === run.run_id;
                return (
                  <button
                    key={run.run_id}
                    type="button"
                    onClick={() => void handleSelectRun(run.run_id)}
                    className={`w-full rounded-xl border p-3 text-left transition-colors ${
                      isSelected
                        ? 'border-[#3BB78F] bg-[#145943]/15'
                        : 'border-[#1F1F1F] bg-[#111111] hover:border-[#2E2E2E]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[11px] font-semibold text-white">
                        {run.topology_id.toUpperCase()} · seed {run.seed}
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                          run.validation_status === 'PASS'
                            ? 'border-[#145943] bg-[#145943]/20 text-[#3BB78F]'
                            : 'border-[#D93852] bg-[#8F162B]/20 text-[#D93852]'
                        }`}
                      >
                        {run.validation_status}
                      </span>
                    </div>
                    <p className="mt-1 truncate font-mono text-[10px] text-[#B5B5B5]">
                      {run.run_id}
                    </p>
                    <div className="mt-1.5 flex items-center justify-between text-[10px] text-[#B5B5B5]">
                      <span>{run.total_records} rows</span>
                      <span>{run.has_evaluation ? 'Stage C Ready' : 'Stage B Only'}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Selected Run Details & Stage C Comparison */}
          <div className="space-y-3 lg:col-span-8">
            {manifestObj && (
              <div className="rounded-xl border border-[#1F1F1F] bg-[#111111] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <p className="font-mono text-xs font-semibold text-white">
                      {String(manifestObj.run_id)}
                    </p>
                    <p className="text-[11px] text-[#B5B5B5]">
                      Source: {String(manifestObj.dataset_source)} · Validation:{' '}
                      {String(manifestObj.validation_status)} · Python {String(manifestObj.python_version || 'N/A')}
                    </p>
                  </div>
                  <span className="inline-flex items-center gap-1 rounded-md border border-[#145943] bg-[#145943]/20 px-2 py-0.5 text-[11px] font-semibold text-[#3BB78F]">
                    <CheckCircle2 className="h-3 w-3" />
                    {String(manifestObj.status)}
                  </span>
                </div>

                {/* Strict 4-Way Provenance Counters */}
                <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                  {[
                    ['Measured (Ryu)', provenance.measured ?? 0],
                    ['Benchmark-Derived', provenance.benchmark_derived ?? 0],
                    ['Synthetic Features', provenance.synthetic ?? 0],
                    ['Simulated', provenance.simulated ?? 0],
                  ].map(([label, val]) => (
                    <div
                      key={String(label)}
                      className="rounded-lg border border-[#1F1F1F] bg-[#0A0A0A] px-2.5 py-2"
                    >
                      <p className="text-[10px] text-[#B5B5B5]">{label}</p>
                      <p className="mt-0.5 font-mono text-sm font-bold text-white">{val}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {evalSummary && (
              <div className="rounded-xl border border-[#1F1F1F] bg-[#111111] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-xs font-semibold text-white">
                    Stage C Chronological Benchmark &amp; Robustness (Seeds: {evalSummary.seeds.join(', ')})
                  </h4>
                  {evalSummary.data_provenance.contains_synthetic && (
                    <span className="rounded border border-[#2B2B2B] bg-[#0A0A0A] px-2 py-0.5 font-mono text-[10px] text-[#B5B5B5]">
                      OFFLINE SYNTHETIC FEATURES
                    </span>
                  )}
                </div>

                <div className="mt-3 overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-[#1F1F1F] text-[#B5B5B5]">
                        <th className="py-2 pr-2 font-semibold">Model</th>
                        <th className="py-2 px-2 text-right font-semibold">Accuracy</th>
                        <th className="py-2 px-2 text-right font-semibold">F1</th>
                        <th className="py-2 px-2 text-right font-semibold">FPR</th>
                        <th className="py-2 px-2 text-right font-semibold">Hit@3</th>
                        <th className="py-2 px-2 text-right font-semibold">Camouflage F1</th>
                        <th className="py-2 pl-2 text-right font-semibold">Latency</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1A1A1A]">
                      {evalSummary.models.map((m) => (
                        <tr key={m.model}>
                          <td className="py-2 pr-2 font-mono text-white">{m.model}</td>
                          <td className="py-2 px-2 text-right font-mono text-white">
                            {fmtMeanStd(m.aggregate.accuracy)}
                          </td>
                          <td className="py-2 px-2 text-right font-mono font-semibold text-[#3BB78F]">
                            {fmtMeanStd(m.aggregate.f1)}
                          </td>
                          <td className="py-2 px-2 text-right font-mono text-[#D93852]">
                            {fmtMeanStd(m.aggregate.fpr)}
                          </td>
                          <td className="py-2 px-2 text-right font-mono text-white">
                            {fmtMeanStd(m.aggregate.localization_hit_at_3)}
                          </td>
                          <td className="py-2 px-2 text-right font-mono text-[#B5B5B5]">
                            {fmtMeanStd(m.robustness?.rate_camouflage?.f1)}
                          </td>
                          <td className="py-2 pl-2 text-right font-mono text-[#B5B5B5]">
                            {fmtLatency(m.aggregate.avg_latency_ms)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {evalSummary.skipped_models.length > 0 && (
                  <div className="mt-3 rounded-lg border border-[#1F1F1F] bg-[#0A0A0A] p-2.5 text-[11px] text-[#B5B5B5]">
                    <span className="font-semibold text-white">Optional Models Skipped on Host:</span>{' '}
                    {evalSummary.skipped_models.map((s) => s.model).join(', ')} (install{' '}
                    <span className="font-mono text-white">requirements-ml.txt</span> + PyTorch/PyG locally to
                    execute full GNN comparisons).
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
