export interface AuthStatusResponse {
  configuredViaEnv: boolean;
  needsSetup: boolean;
  usernameHint: string;
}

export interface AuthUser {
  username: string;
  role: string;
  exp: number;
}

export interface AuthSession {
  token: string;
  expiresIn: number;
  user: AuthUser;
}

const _ENV = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
const _IS_VERCEL =
  typeof window !== 'undefined' && window.location.hostname.endsWith('.vercel.app');
const AUTH_API_BASE = (
  _ENV?.VITE_API_BASE_URL ||
  _ENV?.VITE_TOPOGUARD_API_URL ||
  (_IS_VERCEL ? 'https://dsquare-os.onrender.com' : '')
).replace(/\/+$/, '');

function authUrl(path: string): string {
  return AUTH_API_BASE ? `${AUTH_API_BASE}${path}` : path;
}

async function parseResponse<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 404) {
      throw new Error(
        'Auth API endpoint returned 404. Deploy the app as a Node Web Service (`npm start`) or set VITE_API_BASE_URL to your Render FastAPI backend URL.'
      );
    }
    const message =
      typeof data?.error === 'string'
        ? data.error
        : typeof data?.detail === 'string'
          ? data.detail
          : `Authentication request failed (${res.status})`;
    throw new Error(message);
  }
  return data as T;
}

export const authService = {
  async getStatus(): Promise<AuthStatusResponse> {
    const res = await fetch(authUrl('/api/auth/status'), { method: 'GET' });
    return parseResponse<AuthStatusResponse>(res);
  },

  async setupAdmin(username: string, password: string): Promise<AuthSession> {
    const res = await fetch(authUrl('/api/auth/setup'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    return parseResponse<AuthSession>(res);
  },

  async login(username: string, password: string): Promise<AuthSession> {
    const res = await fetch(authUrl('/api/auth/login'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    return parseResponse<AuthSession>(res);
  },

  async verifyMe(token: string): Promise<{ authenticated: boolean; user: AuthUser }> {
    const res = await fetch(authUrl('/api/auth/me'), {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
    });
    return parseResponse<{ authenticated: boolean; user: AuthUser }>(res);
  },

  async logout(token: string): Promise<void> {
    await fetch(authUrl('/api/auth/logout'), {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    }).catch(() => undefined);
  },
};
