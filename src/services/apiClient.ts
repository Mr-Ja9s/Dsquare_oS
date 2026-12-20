/**
 * TopoGuard-SDN — Optional Real Backend API Client (Stage 4 Integration)
 * ----------------------------------------------------------------------
 * Connects the React dashboard to the FastAPI backend (`topoguard/api/main.py`).
 * Set `VITE_TOPOGUARD_API_URL=http://127.0.0.1:8000` in `.env` when running
 * the local Mininet + Ryu + PyG + FastAPI stack.
 */

const _ENV = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
const _IS_VERCEL =
  typeof window !== 'undefined' && window.location.hostname.endsWith('.vercel.app');

const API_BASE = (
  _ENV?.VITE_API_BASE_URL ||
  _ENV?.VITE_TOPOGUARD_API_URL ||
  (_IS_VERCEL ? 'https://dsquare-os.onrender.com' : 'http://127.0.0.1:8000')
).replace(/\/+$/, '');

export interface BackendHealth {
  status: 'ok' | 'degraded';
  mode: 'live' | 'simulation';
  ryu_connected: boolean;
  switches_online: number[];
  model_loaded: boolean;
  model_file: string | null;
  active_flow_count: number;
  whitelist_size: number;
}

export interface BackendPredictResponse {
  mode: 'live' | 'simulation';
  risk_score: number;
  prediction: 'Normal' | 'DDoS';
  confidence: number;
  risk_tier: 'Low' | 'Medium' | 'High';
  recommended_action: 'monitor' | 'rate_limit' | 'block';
  top_suspicious_sources: Array<{
    source_ip: string;
    host_id: string;
    switch_id: string;
    risk_score: number;
    ddos_probability: number;
    packets_per_sec: number;
    trust_score: number;
  }>;
  target_host: string | null;
  top_features: Array<{
    feature: string;
    importance: number;
    value_label: string;
  }>;
  human_readable_explanation: string;
  trust_scores: Record<string, number>;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...init,
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`TopoGuard API ${path} failed (${res.status}): ${detail}`);
  }
  return (await res.json()) as T;
}

export const topoGuardApi = {
  getHealth: () => requestJson<BackendHealth>('/api/health'),
  getTopology: () => requestJson<Record<string, unknown>>('/api/topology'),
  getFlows: () => requestJson<Array<Record<string, unknown>>>('/api/flows'),
  getAlerts: () => requestJson<Array<Record<string, unknown>>>('/api/alerts'),
  predict: (flows?: Array<Record<string, unknown>>) =>
    requestJson<BackendPredictResponse>('/api/predict', {
      method: 'POST',
      body: JSON.stringify(flows ? { flows } : {}),
    }),
  mitigate: (params: {
    action: 'monitor' | 'rate_limit' | 'block' | 'release';
    source_ip: string;
    approved: boolean;
    target_ip?: string;
    switch_dpid?: number;
    hard_timeout_sec?: number;
  }) =>
    requestJson<Record<string, unknown>>('/api/mitigate', {
      method: 'POST',
      body: JSON.stringify(params),
    }),
};
