import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import express, { Request, Response } from 'express';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// JWT signing secret: reads server-side process.env.JWT_SECRET with an in-memory fallback
const JWT_SECRET =
  process.env.JWT_SECRET && process.env.JWT_SECRET.trim().length >= 16
    ? process.env.JWT_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

const JWT_TTL_SECONDS = 60 * 60 * 4; // 4 hours

interface JwtPayload {
  sub: string;
  role: 'SOC Administrator';
  iat: number;
  exp: number;
  jti: string;
}

interface ClaimedAdminRecord {
  username: string;
  salt: string;
  hashHex: string;
  claimedAt: string;
}

// Server-side in-memory store for first-run claimed admin hash & revoked JWT IDs
let claimedAdmin: ClaimedAdminRecord | null = null;
const revokedJtis = new Set<string>();
const failedLoginAttempts = new Map<string, { count: number; resetAt: number }>();

const base64UrlEncode = (input: string | Buffer): string =>
  Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');

const base64UrlDecode = (input: string): string => {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64').toString('utf8');
};

function signJwt(username: string): { token: string; payload: JwtPayload } {
  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload: JwtPayload = {
    sub: username,
    role: 'SOC Administrator',
    iat: now,
    exp: now + JWT_TTL_SECONDS,
    jti: crypto.randomUUID(),
  };
  const body = base64UrlEncode(JSON.stringify(payload));
  const signature = base64UrlEncode(
    crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest()
  );
  return { token: `${header}.${body}.${signature}`, payload };
}

function verifyJwt(token: string): JwtPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expectedSig = base64UrlEncode(
    crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest()
  );
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(base64UrlDecode(body)) as JwtPayload;
    const now = Math.floor(Date.now() / 1000);
    if (!parsed.sub || !parsed.exp || parsed.exp <= now) return null;
    if (revokedJtis.has(parsed.jti)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function hashPasswordScrypt(password: string, salt: string): string {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const digestA = crypto.createHash('sha256').update(a).digest();
  const digestB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function hasEnvAdminPasscode(): boolean {
  return Boolean(process.env.ADMIN_PASSWORD && process.env.ADMIN_PASSWORD.trim().length > 0);
}

function getEnvAdminUsername(): string {
  return (process.env.ADMIN_USERNAME || 'admin').trim();
}

function extractBearerToken(req: Request): string | null {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  return token.length > 0 ? token : null;
}

function checkRateLimit(clientKey: string): boolean {
  const now = Date.now();
  const entry = failedLoginAttempts.get(clientKey);
  if (!entry || now > entry.resetAt) {
    return true;
  }
  return entry.count < 10;
}

function recordFailedLogin(clientKey: string): void {
  const now = Date.now();
  if (failedLoginAttempts.size > 500) {
    for (const [key, value] of failedLoginAttempts.entries()) {
      if (now > value.resetAt) failedLoginAttempts.delete(key);
    }
  }
  const entry = failedLoginAttempts.get(clientKey);
  if (!entry || now > entry.resetAt) {
    failedLoginAttempts.set(clientKey, { count: 1, resetAt: now + 60_000 });
  } else {
    entry.count += 1;
  }
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '64kb' }));

  // --- Auth API Routes ---

  app.get('/api/auth/status', (_req: Request, res: Response) => {
    const envConfigured = hasEnvAdminPasscode();
    const needsSetup = !envConfigured && claimedAdmin === null;
    res.json({
      configuredViaEnv: envConfigured,
      needsSetup,
      usernameHint: envConfigured
        ? getEnvAdminUsername()
        : claimedAdmin?.username ?? 'admin',
    });
  });

  app.post('/api/auth/setup', (req: Request, res: Response) => {
    if (hasEnvAdminPasscode() || claimedAdmin !== null) {
      res.status(409).json({
        error: 'Admin credentials are already configured. Sign in with your existing password.',
      });
      return;
    }

    const rawUsername = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

    if (rawUsername.length < 3 || rawUsername.length > 32 || !/^[a-zA-Z0-9@._-]+$/.test(rawUsername)) {
      res.status(400).json({
        error: 'Username must be 3–32 characters using letters, numbers, @, dots, underscores, or hyphens.',
      });
      return;
    }
    if (rawPassword.length < 6 || rawPassword.length > 128) {
      res.status(400).json({
        error: 'Password must be at least 6 characters long.',
      });
      return;
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const hashHex = hashPasswordScrypt(rawPassword, salt);
    claimedAdmin = {
      username: rawUsername,
      salt,
      hashHex,
      claimedAt: new Date().toISOString(),
    };

    const { token, payload } = signJwt(rawUsername);
    res.status(201).json({
      token,
      tokenType: 'Bearer',
      expiresIn: JWT_TTL_SECONDS,
      user: {
        username: payload.sub,
        role: payload.role,
        exp: payload.exp,
      },
    });
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const clientKey = req.ip || 'local';
    if (!checkRateLimit(clientKey)) {
      res.status(429).json({ error: 'Too many failed sign-in attempts. Wait one minute and retry.' });
      return;
    }

    const rawUsername = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!rawUsername || !rawPassword) {
      res.status(400).json({ error: 'Username and password are required.' });
      return;
    }

    const envConfigured = hasEnvAdminPasscode();
    if (!envConfigured && claimedAdmin === null) {
      res.status(412).json({
        error: 'First-run admin setup is required before signing in.',
        needsSetup: true,
      });
      return;
    }

    let valid = false;
    let resolvedUsername = rawUsername;

    if (envConfigured) {
      const envUser = getEnvAdminUsername();
      const envPass = process.env.ADMIN_PASSWORD!.trim();
      valid =
        timingSafeStringEqual(rawUsername, envUser) &&
        timingSafeStringEqual(rawPassword, envPass);
      resolvedUsername = envUser;
    } else if (claimedAdmin !== null) {
      const derivedHex = hashPasswordScrypt(rawPassword, claimedAdmin.salt);
      valid =
        timingSafeStringEqual(rawUsername, claimedAdmin.username) &&
        timingSafeStringEqual(derivedHex, claimedAdmin.hashHex);
      resolvedUsername = claimedAdmin.username;
    }

    if (!valid) {
      recordFailedLogin(clientKey);
      res.status(401).json({ error: 'Invalid username or password.' });
      return;
    }

    failedLoginAttempts.delete(clientKey);
    const { token, payload } = signJwt(resolvedUsername);
    res.json({
      token,
      tokenType: 'Bearer',
      expiresIn: JWT_TTL_SECONDS,
      user: {
        username: payload.sub,
        role: payload.role,
        exp: payload.exp,
      },
    });
  });

  app.get('/api/auth/me', (req: Request, res: Response) => {
    const token = extractBearerToken(req);
    if (!token) {
      res.status(401).json({ error: 'Missing Authorization Bearer token.' });
      return;
    }
    const payload = verifyJwt(token);
    if (!payload) {
      res.status(401).json({ error: 'Invalid or expired JWT session.' });
      return;
    }
    res.json({
      authenticated: true,
      user: {
        username: payload.sub,
        role: payload.role,
        exp: payload.exp,
        jti: payload.jti,
      },
    });
  });

  app.post('/api/auth/logout', (req: Request, res: Response) => {
    const token = extractBearerToken(req);
    if (token) {
      const payload = verifyJwt(token);
      if (payload?.jti) {
        revokedJtis.add(payload.jti);
      }
    }
    res.json({ ok: true });
  });

  // Return JSON 404 for unknown API routes instead of falling through to SPA HTML
  app.all('/api/*', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // --- Vite Dev Middleware or Static Production Serving ---
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req: Request, res: Response) => {
      const indexHtml = path.join(distPath, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Production build not found. Run npm run build.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`TopoGuard-SDN server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start TopoGuard-SDN server:', err);
  process.exit(1);
});
