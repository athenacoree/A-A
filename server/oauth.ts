import crypto from 'node:crypto';
import type express from 'express';
import {
  addSecurityEvent,
  appendChainedAudit,
  DEFAULT_OWNER_ID,
  db,
} from './db.ts';
import {
  decryptSecret,
  deleteEphemeralSecret,
  encryptSecret,
  getVaultStatus,
} from './vault.ts';

export type GithubOperationKey =
  | 'read_repos'
  | 'read_actions'
  | 'fork_repo'
  | 'create_from_template'
  | 'write_pr'
  | 'write_workflows'
  | 'dispatch_actions'
  | 'revoke_connection';

export interface PermissionMatrixEntry {
  operation: GithubOperationKey;
  label: string;
  githubAppPermissions: string[];
  oauthScopes: string[];
  level: 'initial_minimal' | 'incremental' | 'always_available';
  whenDenied: string;
}

export const GITHUB_PERMISSION_MATRIX: PermissionMatrixEntry[] = [
  {
    operation: 'read_repos',
    label: 'Lectura básica e inspección de repositorios',
    githubAppPermissions: ['Metadata: read', 'Contents: read'],
    oauthScopes: ['read:user', 'public_repo'],
    level: 'initial_minimal',
    whenDenied: 'Solo permite pegar URL pública o descargar el kit manual.',
  },
  {
    operation: 'read_actions',
    label: 'Consultar estado de GitHub Actions',
    githubAppPermissions: ['Actions: read', 'Checks: read'],
    oauthScopes: ['repo'],
    level: 'incremental',
    whenDenied: 'Oculta el estado remoto de CI y muestra enlace directo a GitHub.',
  },
  {
    operation: 'fork_repo',
    label: 'Crear un fork del repositorio oficial de NOVA',
    githubAppPermissions: ['Contents: read'],
    oauthScopes: ['public_repo'],
    level: 'incremental',
    whenDenied: 'Ofrece enlace directo al diálogo oficial de fork en GitHub.',
  },
  {
    operation: 'create_from_template',
    label: 'Crear repositorio nuevo desde plantilla',
    githubAppPermissions: ['Contents: write'],
    oauthScopes: ['public_repo'],
    level: 'incremental',
    whenDenied: 'Entrega enlace de plantilla nativa y paquete ZIP descargable.',
  },
  {
    operation: 'write_pr',
    label: 'Escribir archivos y abrir Pull Request revisable',
    githubAppPermissions: ['Contents: write', 'Pull requests: write'],
    oauthScopes: ['public_repo'],
    level: 'incremental',
    whenDenied: 'Entrega el parche y ZIP sin modificar el repositorio remoto.',
  },
  {
    operation: 'write_workflows',
    label: 'Crear o actualizar archivos en .github/workflows/',
    githubAppPermissions: ['Workflows: write', 'Contents: write'],
    oauthScopes: ['workflow'],
    level: 'incremental',
    whenDenied: 'Instala el resto de archivos y deja el YAML listo para copiar.',
  },
  {
    operation: 'dispatch_actions',
    label: 'Disparar ejecución manual de Actions',
    githubAppPermissions: ['Actions: write'],
    oauthScopes: ['workflow', 'repo'],
    level: 'incremental',
    whenDenied: 'Indica cómo lanzarlo manualmente desde la pestaña Actions.',
  },
  {
    operation: 'revoke_connection',
    label: 'Revocar conexión y eliminar tokens locales',
    githubAppPermissions: ['N/A (control del usuario)'],
    oauthScopes: [],
    level: 'always_available',
    whenDenied: 'Siempre disponible; elimina sesión y bóveda local al instante.',
  },
];

export const STATE_COOKIE_NAME = 'oauth_state_nonce';
export const SESSION_COOKIE_NAME = 'oauth_session';

const STATE_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_STATES = 1000;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_SESSIONS = 5000;

interface PendingStateEntry {
  nonceHash: string;
  ownerId: string;
  requestedScopes: string[];
  expiresAt: number;
}

interface OAuthSessionEntry {
  connectionId: string;
  ownerId: string;
  expiresAt: number;
}

const g = globalThis as typeof globalThis & {
  __novaOauthStates?: Map<string, PendingStateEntry>;
  __novaOauthSessions?: Map<string, OAuthSessionEntry>;
};

const pendingStates = (g.__novaOauthStates ??= new Map());
const oauthSessions = (g.__novaOauthSessions ??= new Map());

export function getAppUrl(): string {
  const raw = (process.env.APP_URL || 'http://localhost:3000').trim();
  const normalized = raw.replace(/\/+$/, '');
  return normalized.startsWith('http://') || normalized.startsWith('https://')
    ? normalized
    : 'http://localhost:3000';
}

export function getExpectedOrigin(): string {
  return new URL(getAppUrl()).origin;
}

export function getGithubRedirectUri(): string {
  return `${getAppUrl()}/auth/callback`;
}

export function parseCookieHeader(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

export function isAllowedRequestOrigin(originHeader: string | undefined): boolean {
  if (!originHeader) return false;
  return originHeader === getExpectedOrigin();
}

export function getGithubOAuthConfigStatus(): {
  configured: boolean;
  authMode: 'github_app' | 'oauth_app' | 'unconfigured';
  callbackUrl: string;
  officialRepo: string;
  githubAppSlug: string | null;
  vaultStatus: ReturnType<typeof getVaultStatus>;
  missingEnvVars: string[];
} {
  const clientId = (process.env.GITHUB_CLIENT_ID || '').trim();
  const clientSecret = (process.env.GITHUB_CLIENT_SECRET || '').trim();
  const appId = (process.env.GITHUB_APP_ID || '').trim();
  const appSlug = (process.env.GITHUB_APP_SLUG || '').trim() || null;
  const officialRepo = (process.env.NOVA_OFFICIAL_REPO || '').trim();
  const vaultStatus = getVaultStatus();

  const missing: string[] = [];
  if (!clientId) missing.push('GITHUB_CLIENT_ID');
  if (!clientSecret) missing.push('GITHUB_CLIENT_SECRET');

  const configured = Boolean(clientId && clientSecret);
  const authMode = configured ? (appId ? 'github_app' : 'oauth_app') : 'unconfigured';

  return {
    configured,
    authMode,
    callbackUrl: getGithubRedirectUri(),
    officialRepo,
    githubAppSlug: appSlug,
    vaultStatus,
    missingEnvVars: missing,
  };
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function resolveScopesForOperations(
  operations: GithubOperationKey[],
  includePrivate = false,
): string[] {
  const scopes = new Set<string>(['read:user']);
  for (const op of operations) {
    const entry = GITHUB_PERMISSION_MATRIX.find((e) => e.operation === op);
    if (!entry) continue;
    for (const s of entry.oauthScopes) scopes.add(s);
  }
  if (includePrivate && (scopes.has('public_repo') || operations.length > 0)) {
    scopes.delete('public_repo');
    scopes.add('repo');
  }
  return Array.from(scopes);
}

export function hasRequiredScopes(grantedScopes: string[], required: string[]): {
  ok: boolean;
  missingScopes: string[];
} {
  const granted = new Set(grantedScopes);
  const missing: string[] = [];
  for (const reqScope of required) {
    if (reqScope === 'public_repo' && (granted.has('public_repo') || granted.has('repo'))) {
      continue;
    }
    if (!granted.has(reqScope)) missing.push(reqScope);
  }
  return { ok: missing.length === 0, missingScopes: missing };
}

export function createGithubAuthUrl(
  ownerId: string,
  operations: GithubOperationKey[] = ['read_repos'],
  includePrivate = false,
): { url: string; state: string; nonce: string; requestedScopes: string[] } {
  const clientId = (process.env.GITHUB_CLIENT_ID || '').trim();
  const clientSecret = (process.env.GITHUB_CLIENT_SECRET || '').trim();
  if (!clientId || !clientSecret) {
    throw new Error(
      'Integración GitHub no configurada en el servidor (faltan GITHUB_CLIENT_ID y GITHUB_CLIENT_SECRET).',
    );
  }

  const now = Date.now();
  for (const [k, v] of pendingStates.entries()) {
    if (v.expiresAt <= now) pendingStates.delete(k);
  }
  while (pendingStates.size >= MAX_PENDING_STATES) {
    const oldest = pendingStates.keys().next().value;
    if (!oldest) break;
    pendingStates.delete(oldest);
  }

  const requestedScopes = resolveScopesForOperations(operations, includePrivate);
  const state = crypto.randomBytes(32).toString('hex');
  const nonce = crypto.randomBytes(32).toString('hex');
  pendingStates.set(state, {
    nonceHash: sha256Hex(nonce),
    ownerId,
    requestedScopes,
    expiresAt: now + STATE_TTL_MS,
  });

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: getGithubRedirectUri(),
    scope: requestedScopes.join(' '),
    state,
    allow_signup: 'true',
  });

  return {
    url: `https://github.com/login/oauth/authorize?${params.toString()}`,
    state,
    nonce,
    requestedScopes,
  };
}

export function consumeGithubOAuthState(
  incomingState: string | undefined,
  cookieNonce: string | undefined,
): PendingStateEntry | null {
  if (!incomingState || !cookieNonce) return null;
  const entry = pendingStates.get(incomingState);
  if (!entry) return null;
  pendingStates.delete(incomingState); // Single-use
  if (entry.expiresAt <= Date.now()) return null;

  const expected = Buffer.from(entry.nonceHash, 'utf8');
  const actual = Buffer.from(sha256Hex(cookieNonce), 'utf8');
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
    return null;
  }
  return entry;
}

export function setOAuthCookie(
  res: express.Response,
  name: string,
  value: string,
  opts: { maxAgeSec: number; path?: string },
): void {
  // No Partitioned attribute so popup callback & iframe share the same cookie jar
  res.cookie(name, value, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    path: opts.path || '/',
    maxAge: opts.maxAgeSec * 1000,
  });
}

export function clearOAuthCookie(res: express.Response, name: string, cookiePath = '/'): void {
  res.clearCookie(name, {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    path: cookiePath,
  });
}

export function renderOAuthCallbackHtml(success: boolean, errorMessage?: string): string {
  const payload = success
    ? { type: 'OAUTH_AUTH_SUCCESS' }
    : { type: 'OAUTH_AUTH_ERROR', error: errorMessage || 'Autenticación cancelada o fallida.' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const text = success
    ? 'Conexión con GitHub completada. Esta ventana se cerrará automáticamente.'
    : 'No se pudo completar la conexión con GitHub. Puedes cerrar esta ventana.';
  return `<!doctype html>
<html lang="es">
  <head><meta charset="utf-8" /><title>NOVA — Autorización GitHub</title></head>
  <body style="font-family:system-ui,sans-serif;padding:24px;color:#0f172a;">
    <script>
      (function () {
        var msg = ${safeJson};
        if (window.opener) {
          window.opener.postMessage(msg, window.location.origin);
          window.close();
        } else {
          window.location.href = '/';
        }
      })();
    </script>
    <p>${text}</p>
  </body>
</html>`;
}

export function saveProviderConnection(input: {
  ownerId?: string;
  provider: 'github';
  accountLogin: string;
  accountAvatarUrl?: string | null;
  authMode: 'github_app' | 'oauth_app';
  scopes: string[];
  accessToken: string;
  expiresAt?: string | null;
}): { connectionId: string; sessionId: string; storageMode: string } {
  const ownerId = input.ownerId || DEFAULT_OWNER_ID;
  const nowIso = new Date().toISOString();

  // Reuse / update existing active connection for same owner + provider + account
  const existing = db
    .prepare(
      'SELECT id, memory_ref FROM provider_connections WHERE owner_id = ? AND provider = ? AND account_login = ? LIMIT 1',
    )
    .get(ownerId, input.provider, input.accountLogin);

  const sealed = encryptSecret(input.accessToken, 'github-oauth');
  let connectionId: string;

  if (existing) {
    connectionId = String(existing.id);
    if (existing.memory_ref) deleteEphemeralSecret(String(existing.memory_ref));
    db.prepare(`
      UPDATE provider_connections
      SET auth_mode = ?, scopes_json = ?, encrypted_token = ?, memory_ref = ?, key_version = ?,
          account_avatar_url = ?, status = 'active', expires_at = ?, updated_at = ?
      WHERE id = ? AND owner_id = ?
    `).run(
      input.authMode,
      JSON.stringify(input.scopes),
      sealed.persistedCiphertext,
      sealed.memoryRef,
      sealed.keyVersion,
      input.accountAvatarUrl ?? null,
      input.expiresAt ?? null,
      nowIso,
      connectionId,
      ownerId,
    );
  } else {
    connectionId = `conn_${crypto.randomUUID().slice(0, 10)}`;
    db.prepare(`
      INSERT INTO provider_connections (
        id, owner_id, provider, account_login, account_avatar_url, auth_mode,
        scopes_json, encrypted_token, memory_ref, key_version, status, expires_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
    `).run(
      connectionId,
      ownerId,
      input.provider,
      input.accountLogin,
      input.accountAvatarUrl ?? null,
      input.authMode,
      JSON.stringify(input.scopes),
      sealed.persistedCiphertext,
      sealed.memoryRef,
      sealed.keyVersion,
      input.expiresAt ?? null,
      nowIso,
      nowIso,
    );
  }

  // Create bounded server-side session mapping
  const now = Date.now();
  for (const [k, v] of oauthSessions.entries()) {
    if (v.expiresAt <= now) oauthSessions.delete(k);
  }
  while (oauthSessions.size >= MAX_SESSIONS) {
    const oldest = oauthSessions.keys().next().value;
    if (!oldest) break;
    oauthSessions.delete(oldest);
  }
  const sessionId = crypto.randomBytes(24).toString('hex');
  oauthSessions.set(sessionId, {
    connectionId,
    ownerId,
    expiresAt: now + SESSION_TTL_MS,
  });

  appendChainedAudit({
    ownerId,
    actor: input.accountLogin,
    action: 'github_connected',
    summary: `Conexión GitHub (${input.authMode}) establecida con permisos mínimos (${input.scopes.join(', ')}).`,
    details: { connectionId, authMode: input.authMode, scopes: input.scopes, storageMode: sealed.mode },
  });

  return { connectionId, sessionId, storageMode: sealed.mode };
}

export interface PublicConnectionRecord {
  id: string;
  provider: string;
  accountLogin: string;
  accountAvatarUrl: string | null;
  authMode: string;
  scopes: string[];
  status: string;
  storageMode: 'persistent_aes256gcm' | 'ephemeral_memory';
  tokenAvailable: boolean;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export function listProviderConnections(ownerId = DEFAULT_OWNER_ID): PublicConnectionRecord[] {
  const rows = db
    .prepare('SELECT * FROM provider_connections WHERE owner_id = ? ORDER BY updated_at DESC')
    .all(ownerId);
  return rows.map((r) => {
    const hasCipher = Boolean(r.encrypted_token);
    const memRef = r.memory_ref ? String(r.memory_ref) : null;
    let tokenAvailable = false;
    try {
      tokenAvailable = Boolean(
        decryptSecret(hasCipher ? String(r.encrypted_token) : null, 'github-oauth', memRef),
      );
    } catch {
      tokenAvailable = false;
    }
    return {
      id: String(r.id),
      provider: String(r.provider),
      accountLogin: String(r.account_login),
      accountAvatarUrl: r.account_avatar_url ? String(r.account_avatar_url) : null,
      authMode: String(r.auth_mode),
      scopes: JSON.parse(String(r.scopes_json || '[]')) as string[],
      status: String(r.status),
      storageMode: hasCipher ? 'persistent_aes256gcm' : 'ephemeral_memory',
      tokenAvailable,
      expiresAt: r.expires_at ? String(r.expires_at) : null,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  });
}

export function getActiveConnectionFromSession(req: express.Request): {
  connectionId: string;
  ownerId: string;
  accountLogin: string;
  scopes: string[];
  accessToken: string;
} | null {
  const cookies = parseCookieHeader(req.headers.cookie);
  const sid = cookies[SESSION_COOKIE_NAME];
  if (!sid) return null;
  const sess = oauthSessions.get(sid);
  if (!sess || sess.expiresAt <= Date.now()) {
    if (sid) oauthSessions.delete(sid);
    return null;
  }
  const row = db
    .prepare('SELECT * FROM provider_connections WHERE id = ? AND owner_id = ? AND status = ?')
    .get(sess.connectionId, sess.ownerId, 'active');
  if (!row) return null;
  const token = decryptSecret(
    row.encrypted_token ? String(row.encrypted_token) : null,
    'github-oauth',
    row.memory_ref ? String(row.memory_ref) : null,
  );
  if (!token) return null;
  return {
    connectionId: String(row.id),
    ownerId: String(row.owner_id),
    accountLogin: String(row.account_login),
    scopes: JSON.parse(String(row.scopes_json || '[]')) as string[],
    accessToken: token,
  };
}

export function getConnectionTokenById(
  connectionId: string,
  ownerId = DEFAULT_OWNER_ID,
): { accountLogin: string; scopes: string[]; accessToken: string } | null {
  const row = db
    .prepare('SELECT * FROM provider_connections WHERE id = ? AND owner_id = ? AND status = ?')
    .get(connectionId, ownerId, 'active');
  if (!row) return null;
  const token = decryptSecret(
    row.encrypted_token ? String(row.encrypted_token) : null,
    'github-oauth',
    row.memory_ref ? String(row.memory_ref) : null,
  );
  if (!token) return null;
  return {
    accountLogin: String(row.account_login),
    scopes: JSON.parse(String(row.scopes_json || '[]')) as string[],
    accessToken: token,
  };
}

export async function revokeProviderConnection(
  connectionId: string,
  ownerId = DEFAULT_OWNER_ID,
  fetchFn: typeof fetch = fetch,
): Promise<{ ok: boolean; remoteRevoked: boolean; note: string }> {
  const row = db
    .prepare('SELECT * FROM provider_connections WHERE id = ? AND owner_id = ?')
    .get(connectionId, ownerId);
  if (!row) {
    return { ok: false, remoteRevoked: false, note: 'Conexión no encontrada.' };
  }

  let remoteRevoked = false;
  let tokenPlain: string | null = null;
  try {
    tokenPlain = decryptSecret(
      row.encrypted_token ? String(row.encrypted_token) : null,
      'github-oauth',
      row.memory_ref ? String(row.memory_ref) : null,
    );
  } catch {
    tokenPlain = null;
  }

  const clientId = (process.env.GITHUB_CLIENT_ID || '').trim();
  const clientSecret = (process.env.GITHUB_CLIENT_SECRET || '').trim();
  if (tokenPlain && clientId && clientSecret) {
    try {
      const basic = Buffer.from(`${clientId}:${clientSecret}`, 'utf8').toString('base64');
      const res = await fetchFn(`https://api.github.com/applications/${clientId}/grant`, {
        method: 'DELETE',
        headers: {
          Authorization: `Basic ${basic}`,
          Accept: 'application/vnd.github+json',
          'Content-Type': 'application/json',
          'User-Agent': 'NOVA-Studio/3.0',
        },
        body: JSON.stringify({ access_token: tokenPlain }),
      });
      remoteRevoked = res.ok || res.status === 204;
    } catch {
      remoteRevoked = false;
    }
  }

  deleteEphemeralSecret(row.memory_ref ? String(row.memory_ref) : null);
  db.prepare(`
    UPDATE provider_connections
    SET status = 'revoked', encrypted_token = NULL, memory_ref = NULL, updated_at = ?
    WHERE id = ? AND owner_id = ?
  `).run(new Date().toISOString(), connectionId, ownerId);

  for (const [sid, sess] of oauthSessions.entries()) {
    if (sess.connectionId === connectionId) oauthSessions.delete(sid);
  }

  addSecurityEvent(
    {
      severity: 'info',
      category: 'sandbox',
      message: `Conexión GitHub ${String(row.account_login)} revocada (remoto: ${remoteRevoked ? 'confirmado' : 'solo local'}).`,
      target: connectionId,
    },
    ownerId,
  );
  appendChainedAudit({
    ownerId,
    actor: ownerId,
    action: 'github_revoked',
    summary: `Conexión ${String(row.account_login)} revocada localmente${remoteRevoked ? ' y en GitHub' : ''}.`,
    details: { connectionId, remoteRevoked },
  });

  return {
    ok: true,
    remoteRevoked,
    note: remoteRevoked
      ? 'Token eliminado localmente y revocado en GitHub.'
      : 'Token eliminado localmente. Puedes revocarlo también en GitHub Settings → Applications.',
  };
}

export async function exchangeGithubOAuthCode(
  code: string,
  fetchFn: typeof fetch = fetch,
): Promise<{
  accessToken: string;
  grantedScopes: string[];
  accountLogin: string;
  accountAvatarUrl: string | null;
}> {
  const clientId = (process.env.GITHUB_CLIENT_ID || '').trim();
  const clientSecret = (process.env.GITHUB_CLIENT_SECRET || '').trim();
  if (!clientId || !clientSecret) {
    throw new Error('Faltan credenciales de GitHub en el servidor.');
  }

  const tokenRes = await fetchFn('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'User-Agent': 'NOVA-Studio/3.0',
    },
    body: JSON.stringify({
      client_id: clientId,
      client_secret: clientSecret,
      code,
      redirect_uri: getGithubRedirectUri(),
    }),
  });

  if (!tokenRes.ok) {
    throw new Error(`Error intercambiando código con GitHub (HTTP ${tokenRes.status}).`);
  }
  const tokenJson = (await tokenRes.json()) as {
    access_token?: string;
    scope?: string;
    error?: string;
    error_description?: string;
  };
  if (!tokenJson.access_token) {
    throw new Error(tokenJson.error_description || tokenJson.error || 'GitHub no devolvió token.');
  }

  const userRes = await fetchFn('https://api.github.com/user', {
    headers: {
      Authorization: `Bearer ${tokenJson.access_token}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'NOVA-Studio/3.0',
    },
  });
  if (!userRes.ok) {
    throw new Error(`No se pudo verificar el perfil de GitHub (HTTP ${userRes.status}).`);
  }
  const userJson = (await userRes.json()) as { login?: string; avatar_url?: string };
  const grantedScopes = (tokenJson.scope || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    accessToken: tokenJson.access_token,
    grantedScopes,
    accountLogin: userJson.login || 'github-user',
    accountAvatarUrl: userJson.avatar_url ?? null,
  };
}
