import crypto from 'node:crypto';
import type express from 'express';
import { addSecurityEvent, db } from './db.ts';

db.exec(`
  CREATE TABLE IF NOT EXISTS admin_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    passcode_hash TEXT NOT NULL,
    claimed_at TEXT NOT NULL
  );
`);

// Ephemeral in-memory fallback signing secret (never persisted to disk or .env.example)
const SIGNING_SECRET = process.env.NOVA_SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const revokedJtis = new Set<string>();

interface SessionPayload {
  sub: 'nova-admin';
  ownerId?: string;
  jti: string;
  iat: number;
  exp: number;
}

function hashPasscodeScrypt(passcode: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(passcode, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasscodeScrypt(passcode: string, stored: string): boolean {
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const [salt, hexHash] = parts;
  const expected = Buffer.from(hexHash, 'hex');
  const actual = crypto.scryptSync(passcode, salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function timingSafeComparePlain(a: string, b: string): boolean {
  const digestA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const digestB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function signToken(payload: SessionPayload): string {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SIGNING_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

export function verifySessionToken(token: string): SessionPayload | null {
  const dot = token.indexOf('.');
  if (dot <= 0) return null;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expectedSig = crypto.createHmac('sha256', SIGNING_SECRET).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as SessionPayload;
    if (parsed.sub !== 'nova-admin' || typeof parsed.exp !== 'number' || Date.now() > parsed.exp) {
      return null;
    }
    if (revokedJtis.has(parsed.jti)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function getEnvAdminPasscode(): string {
  return (process.env.NOVA_ADMIN_PASSCODE || '').trim();
}

export function getBootstrapToken(): string {
  return (process.env.NOVA_BOOTSTRAP_TOKEN || '').trim();
}

export function isPublicDeployment(): boolean {
  return (
    process.env.NODE_ENV === 'production' ||
    Boolean(process.env.K_SERVICE) ||
    Boolean(process.env.RAILWAY_ENVIRONMENT) ||
    Boolean(process.env.RENDER) ||
    Boolean(process.env.FLY_APP_NAME)
  );
}

export function isLoopbackRequest(req: express.Request): boolean {
  const xff = String(req.headers['x-forwarded-for'] || '').trim();
  if (xff) {
    const firstIp = xff.split(',')[0].trim();
    if (firstIp !== '127.0.0.1' && firstIp !== '::1' && firstIp !== '::ffff:127.0.0.1') {
      return false;
    }
  }
  const addr = String(req.socket?.remoteAddress || '');
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

export function getAuthStatus(): {
  initialized: boolean;
  source: 'env' | 'db' | 'unconfigured';
  envConfigured: boolean;
  requiresSetup: boolean;
  bootstrapTokenRequired: boolean;
  publicSetupLocked: boolean;
  setupBlockedReason: string | null;
} {
  const envPass = getEnvAdminPasscode();
  const bootstrapConfigured = getBootstrapToken().length > 0;
  const publicDeploy = isPublicDeployment();

  if (envPass.length > 0) {
    return {
      initialized: true,
      source: 'env',
      envConfigured: true,
      requiresSetup: false,
      bootstrapTokenRequired: false,
      publicSetupLocked: false,
      setupBlockedReason: null,
    };
  }
  const row = db.prepare('SELECT id FROM admin_config WHERE id = 1').get();
  if (row) {
    return {
      initialized: true,
      source: 'db',
      envConfigured: false,
      requiresSetup: false,
      bootstrapTokenRequired: false,
      publicSetupLocked: false,
      setupBlockedReason: null,
    };
  }
  const publicSetupLocked = publicDeploy && !bootstrapConfigured;
  return {
    initialized: false,
    source: 'unconfigured',
    envConfigured: false,
    requiresSetup: true,
    bootstrapTokenRequired: bootstrapConfigured,
    publicSetupLocked,
    setupBlockedReason: publicSetupLocked
      ? 'Reclamo inicial bloqueado en entorno público. Configura NOVA_ADMIN_PASSCODE o NOVA_BOOTSTRAP_TOKEN en las variables del servidor.'
      : null,
  };
}

export const PRIMARY_ADMIN_OWNER_ID = 'admin:primary';

export function issueAdminToken(ownerId = PRIMARY_ADMIN_OWNER_ID): { token: string; expiresAt: string } {
  const now = Date.now();
  const payload: SessionPayload = {
    sub: 'nova-admin',
    ownerId,
    jti: crypto.randomUUID(),
    iat: now,
    exp: now + SESSION_TTL_MS,
  };
  return {
    token: signToken(payload),
    expiresAt: new Date(payload.exp).toISOString(),
  };
}

// Never fall back to a shared identity on unauthenticated requests
export function getRequestOwnerId(req: express.Request): string | null {
  const auth = verifyAdminRequest(req);
  if (auth.ok && auth.payload?.ownerId) return auth.payload.ownerId;
  return null;
}

export function setupInitialAdmin(
  passcode: string,
  opts?: { bootstrapToken?: string; isLoopback?: boolean },
): { token: string; expiresAt: string } {
  const envPass = getEnvAdminPasscode();
  if (envPass.length > 0) {
    throw new Error('La clave administrativa ya está configurada en NOVA_ADMIN_PASSCODE.');
  }
  const existing = db.prepare('SELECT id FROM admin_config WHERE id = 1').get();
  if (existing) {
    throw new Error('El administrador inicial ya existe. Inicia sesión con tu contraseña.');
  }

  const expectedBootstrap = getBootstrapToken();
  if (expectedBootstrap.length > 0) {
    const provided = String(opts?.bootstrapToken || '').trim();
    if (!provided || !timingSafeComparePlain(provided, expectedBootstrap)) {
      throw new Error('Token de bootstrap inválido o ausente (NOVA_BOOTSTRAP_TOKEN).');
    }
  } else if (isPublicDeployment() || opts?.isLoopback === false) {
    throw new Error(
      'Inicialización bloqueada en acceso remoto/público sin NOVA_BOOTSTRAP_TOKEN ni NOVA_ADMIN_PASSCODE.',
    );
  }

  const clean = String(passcode || '');
  if (clean.length < 8) {
    throw new Error('La contraseña administrativa inicial debe tener al menos 8 caracteres.');
  }
  const hash = hashPasscodeScrypt(clean);
  const nowIso = new Date().toISOString();
  const info = db
    .prepare('INSERT OR IGNORE INTO admin_config (id, passcode_hash, claimed_at) VALUES (1, ?, ?)')
    .run(hash, nowIso);
  if (Number(info.changes) === 0) {
    throw new Error('El administrador inicial ya existe.');
  }
  addSecurityEvent(
    {
      severity: 'info',
      category: 'sandbox',
      message: 'Contraseña administrativa inicial configurada y bloqueada en servidor (scrypt).',
      target: '/api/auth/setup',
    },
    PRIMARY_ADMIN_OWNER_ID,
  );
  return issueAdminToken(PRIMARY_ADMIN_OWNER_ID);
}

export function loginAdmin(passcode: string): {
  ok: boolean;
  token?: string;
  expiresAt?: string;
  reason?: string;
} {
  const clean = String(passcode || '');
  if (!clean) return { ok: false, reason: 'Contraseña requerida.' };
  const envPass = getEnvAdminPasscode();
  if (envPass.length > 0) {
    if (!timingSafeComparePlain(clean, envPass)) {
      return { ok: false, reason: 'Contraseña administrativa incorrecta.' };
    }
    return { ok: true, ...issueAdminToken(PRIMARY_ADMIN_OWNER_ID) };
  }
  const row = db.prepare('SELECT passcode_hash FROM admin_config WHERE id = 1').get();
  if (!row || !row.passcode_hash) {
    return { ok: false, reason: 'El administrador inicial aún no ha sido configurado.' };
  }
  if (!verifyPasscodeScrypt(clean, String(row.passcode_hash))) {
    return { ok: false, reason: 'Contraseña administrativa incorrecta.' };
  }
  return { ok: true, ...issueAdminToken(PRIMARY_ADMIN_OWNER_ID) };
}

export function revokeSessionToken(tokenOrHeader: string | undefined): void {
  if (!tokenOrHeader) return;
  const token = tokenOrHeader.startsWith('Bearer ')
    ? tokenOrHeader.slice(7).trim()
    : tokenOrHeader.trim();
  if (!token) return;
  const payload = verifySessionToken(token);
  if (payload) {
    revokedJtis.add(payload.jti);
    if (revokedJtis.size > 2000) {
      const first = revokedJtis.values().next().value;
      if (first) revokedJtis.delete(first);
    }
  }
}

export function verifyAdminRequest(req: express.Request): {
  ok: boolean;
  payload: SessionPayload | null;
} {
  const token = extractBearerToken(req);
  if (!token) return { ok: false, payload: null };
  const payload = verifySessionToken(token);
  return { ok: Boolean(payload), payload };
}

export function extractBearerToken(req: express.Request): string | null {
  const auth = req.headers.authorization;
  if (!auth || typeof auth !== 'string') return null;
  if (!auth.startsWith('Bearer ')) return null;
  return auth.slice(7).trim() || null;
}

export function requireAdminAuth(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction,
): void {
  const token = extractBearerToken(req);
  if (!token) {
    addSecurityEvent({
      severity: 'blocked',
      category: 'sandbox',
      message: `Acceso administrativo no autenticado rechazado en ${req.method} ${req.originalUrl}.`,
      target: req.originalUrl,
    });
    res.status(401).json({
      error: 'Autenticación administrativa requerida. Desbloquea el panel de administración.',
      requiresAuth: true,
    });
    return;
  }

  const payload = verifySessionToken(token);
  if (!payload) {
    addSecurityEvent({
      severity: 'blocked',
      category: 'sandbox',
      message: `Token de sesión inválido o expirado rechazado en ${req.method} ${req.originalUrl}.`,
      target: req.originalUrl,
    });
    res.status(401).json({
      error: 'Sesión administrativa inválida o expirada. Vuelve a iniciar sesión.',
      requiresAuth: true,
    });
    return;
  }

  next();
}
