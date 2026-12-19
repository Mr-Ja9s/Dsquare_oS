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

async function parseResponse<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const message =
      typeof data?.error === 'string'
        ? data.error
        : `Authentication request failed (${res.status})`;
    throw new Error(message);
  }
  return data as T;
}

export const authService = {
  async getStatus(): Promise<AuthStatusResponse> {
    const res = await fetch('/api/auth/status', { method: 'GET' });
    return parseResponse<AuthStatusResponse>(res);
  },

  async setupAdmin(username: string, password: string): Promise<AuthSession> {
    const res = await fetch('/api/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    return parseResponse<AuthSession>(res);
  },

  async login(username: string, password: string): Promise<AuthSession> {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    return parseResponse<AuthSession>(res);
  },

  async verifyMe(token: string): Promise<{ authenticated: boolean; user: AuthUser }> {
    const res = await fetch('/api/auth/me', {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
    });
    return parseResponse<{ authenticated: boolean; user: AuthUser }>(res);
  },

  async logout(token: string): Promise<void> {
    await fetch('/api/auth/logout', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    }).catch(() => undefined);
  },
};
