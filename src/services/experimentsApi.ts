import { ExperimentRunDetail, ExperimentRunSummary } from '../types/sdn';

const _ENV = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
const _IS_VERCEL =
  typeof window !== 'undefined' && window.location.hostname.endsWith('.vercel.app');
const DEFAULT_API_BASE = (
  _ENV?.VITE_API_BASE_URL ||
  _ENV?.VITE_TOPOGUARD_API_URL ||
  (_IS_VERCEL ? 'https://dsquare-os.onrender.com' : '')
).replace(/\/+$/, '');

export function getDefaultExperimentsApiBase(): string {
  return DEFAULT_API_BASE;
}

function buildUrl(apiBase: string, path: string): string {
  const cleanBase = apiBase.trim().replace(/\/+$/, '');
  return cleanBase ? `${cleanBase}${path}` : path;
}

export async function fetchExperimentRuns(apiBase: string): Promise<ExperimentRunSummary[]> {
  const res = await fetch(buildUrl(apiBase, '/api/experiments/runs'), {
    method: 'GET',
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`Backend returned HTTP ${res.status}`);
  }
  const data = await res.json();
  if (!Array.isArray(data)) {
    throw new Error('Unexpected response format from /api/experiments/runs');
  }
  return data as ExperimentRunSummary[];
}

export async function fetchExperimentRunDetail(
  apiBase: string,
  runId: string
): Promise<ExperimentRunDetail> {
  const res = await fetch(
    buildUrl(apiBase, `/api/experiments/runs/${encodeURIComponent(runId)}`),
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
    }
  );
  if (!res.ok) {
    throw new Error(`Failed to fetch run detail (HTTP ${res.status})`);
  }
  return (await res.json()) as ExperimentRunDetail;
}

export async function triggerExperimentRun(
  apiBase: string,
  payload: {
    topology_id: 'small' | 'medium';
    seed: number;
    num_windows: number;
    run_stage_c: boolean;
    eval_seeds: number[];
  }
): Promise<ExperimentRunDetail> {
  const res = await fetch(buildUrl(apiBase, '/api/experiments/run'), {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(text || `Experiment execution failed (HTTP ${res.status})`);
  }
  return (await res.json()) as ExperimentRunDetail;
}
