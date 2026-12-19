import crypto from 'node:crypto';

export type VaultMode = 'persistent_aes256gcm' | 'ephemeral_memory';

export interface VaultStatus {
  mode: VaultMode;
  persistentEncryptionReady: boolean;
  keyVersion: string | null;
  notice: string;
}

export interface EncryptedEnvelope {
  v: number;
  purpose: string;
  iv: string;
  tag: string;
  ct: string;
}

const CURRENT_KEY_VERSION = 1;
const ephemeralFallbackMap = new Map<string, string>();

function getRawMasterKey(): string | null {
  const raw = (process.env.NOVA_ENCRYPTION_KEY || '').trim();
  return raw.length >= 16 ? raw : null;
}

export function getVaultStatus(): VaultStatus {
  const master = getRawMasterKey();
  if (master) {
    return {
      mode: 'persistent_aes256gcm',
      persistentEncryptionReady: true,
      keyVersion: `v${CURRENT_KEY_VERSION}`,
      notice: 'Cifrado persistente AES-256-GCM con HKDF-SHA256 activo desde NOVA_ENCRYPTION_KEY.',
    };
  }
  const hasShort = (process.env.NOVA_ENCRYPTION_KEY || '').trim().length > 0;
  return {
    mode: 'ephemeral_memory',
    persistentEncryptionReady: false,
    keyVersion: null,
    notice: hasShort
      ? 'NOVA_ENCRYPTION_KEY debe tener al menos 16 caracteres. Los tokens externos se mantienen solo en memoria de sesión.'
      : 'NOVA_ENCRYPTION_KEY no está configurada. Por seguridad, NOVA no usa claves fijas y guarda tokens externos solo en memoria efímera.',
  };
}

function derivePurposeKey(purpose: string, keyVersion = CURRENT_KEY_VERSION): Buffer {
  const master = getRawMasterKey();
  if (!master) {
    throw new Error('NOVA_ENCRYPTION_KEY no configurada (mínimo 16 caracteres).');
  }
  const salt = Buffer.from(`nova-vault-salt-v${keyVersion}`, 'utf8');
  const info = Buffer.from(`nova-purpose:${purpose}`, 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.from(master, 'utf8'), salt, info, 32));
}

export function encryptSecret(plaintext: string, purpose: string): {
  persistedCiphertext: string | null;
  memoryRef: string;
  keyVersion: number | null;
  mode: VaultMode;
} {
  const master = getRawMasterKey();
  const memoryRef = `mem_${crypto.randomUUID()}`;
  if (!master) {
    ephemeralFallbackMap.set(memoryRef, plaintext);
    return {
      persistedCiphertext: null,
      memoryRef,
      keyVersion: null,
      mode: 'ephemeral_memory',
    };
  }

  const key = derivePurposeKey(purpose, CURRENT_KEY_VERSION);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(`${purpose}:v${CURRENT_KEY_VERSION}`, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  const envelope: EncryptedEnvelope = {
    v: CURRENT_KEY_VERSION,
    purpose,
    iv: iv.toString('base64url'),
    tag: tag.toString('base64url'),
    ct: encrypted.toString('base64url'),
  };

  return {
    persistedCiphertext: JSON.stringify(envelope),
    memoryRef,
    keyVersion: CURRENT_KEY_VERSION,
    mode: 'persistent_aes256gcm',
  };
}

export function decryptSecret(
  persistedCiphertext: string | null | undefined,
  purpose: string,
  memoryRef?: string | null,
): string | null {
  if (persistedCiphertext) {
    const parsed = JSON.parse(persistedCiphertext) as EncryptedEnvelope;
    if (!parsed || typeof parsed.v !== 'number' || parsed.purpose !== purpose) {
      throw new Error('Sobre cifrado inválido o propósito no coincidente.');
    }
    const key = derivePurposeKey(purpose, parsed.v);
    const iv = Buffer.from(parsed.iv, 'base64url');
    const tag = Buffer.from(parsed.tag, 'base64url');
    const ct = Buffer.from(parsed.ct, 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(`${purpose}:v${parsed.v}`, 'utf8'));
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ct), decipher.final()]);
    return decrypted.toString('utf8');
  }
  if (memoryRef && ephemeralFallbackMap.has(memoryRef)) {
    return ephemeralFallbackMap.get(memoryRef) ?? null;
  }
  return null;
}

export function deleteEphemeralSecret(memoryRef: string | null | undefined): void {
  if (memoryRef) ephemeralFallbackMap.delete(memoryRef);
}

// Signed short-lived download tokens (for temporary ZIP exports)
const EPHEMERAL_SIGNING_FALLBACK = crypto.randomBytes(32);

function getTokenSigningKey(): Buffer {
  const master = getRawMasterKey();
  if (master) return derivePurposeKey('download-token', CURRENT_KEY_VERSION);
  return EPHEMERAL_SIGNING_FALLBACK;
}

export function hashOpaqueToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

export function signShortLivedToken(payload: Record<string, unknown>, ttlMs: number): {
  token: string;
  tokenHash: string;
  expiresAt: string;
} {
  const exp = Date.now() + ttlMs;
  const body = Buffer.from(JSON.stringify({ ...payload, exp }), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getTokenSigningKey()).update(body).digest('base64url');
  const token = `${body}.${sig}`;
  return {
    token,
    tokenHash: hashOpaqueToken(token),
    expiresAt: new Date(exp).toISOString(),
  };
}

export function verifyShortLivedToken<T extends Record<string, unknown>>(token: string): T | null {
  const dot = token.indexOf('.');
  if (dot <= 0) return null;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = crypto.createHmac('sha256', getTokenSigningKey()).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as T & { exp?: number };
    if (typeof parsed.exp !== 'number' || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}
