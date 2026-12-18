import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { WORKSPACES_DIR } from './db.ts';

// ---------------------------------------------------------------------------
// 1. Path Confinement & Symlink Protection
// ---------------------------------------------------------------------------

export function resolveSafePath(
  baseDir: string,
  untrustedRelPath: string,
  options: { mustExist?: boolean; allowDir?: boolean } = {},
): string {
  if (untrustedRelPath.includes('\0')) {
    throw new Error('Ruta rechazada: carácter nulo detectado.');
  }
  const realBase = fs.existsSync(baseDir) ? fs.realpathSync(baseDir) : path.resolve(baseDir);
  const cleaned = untrustedRelPath.replace(/^[/\\]+/, '');
  const candidate = path.resolve(realBase, cleaned);

  if (candidate !== realBase && !candidate.startsWith(realBase + path.sep)) {
    throw new Error('Ruta fuera del directorio permitido bloqueada por NOVA Shield.');
  }

  if (fs.existsSync(candidate)) {
    const stat = fs.lstatSync(candidate);
    if (stat.isSymbolicLink()) {
      throw new Error('Enlace simbólico bloqueado por seguridad en el workspace.');
    }
    const realTarget = fs.realpathSync(candidate);
    if (realTarget !== realBase && !realTarget.startsWith(realBase + path.sep)) {
      throw new Error('Resolución real de archivo fuera del directorio permitido.');
    }
    if (!options.allowDir && stat.isDirectory()) {
      throw new Error('La ruta apunta a un directorio en lugar de un archivo.');
    }
    return realTarget;
  }

  if (options.mustExist) {
    throw new Error('Archivo no encontrado dentro del directorio permitido.');
  }

  // Ensure existing ancestor directory resolves inside realBase
  let ancestor = path.dirname(candidate);
  while (ancestor && ancestor !== path.dirname(ancestor) && !fs.existsSync(ancestor)) {
    ancestor = path.dirname(ancestor);
  }
  if (fs.existsSync(ancestor)) {
    const realAncestor = fs.realpathSync(ancestor);
    if (realAncestor !== realBase && !realAncestor.startsWith(realBase + path.sep)) {
      throw new Error('Directorio padre fuera del límite permitido.');
    }
  }

  return candidate;
}

export function getAllowedImportRoots(): string[] {
  const roots: string[] = [];
  const envRoot = (process.env.NOVA_IMPORT_ROOT || '').trim();
  if (envRoot) {
    roots.push(path.resolve(envRoot));
  }
  const defaultImportsDir = path.resolve(process.cwd(), 'imports');
  if (!fs.existsSync(defaultImportsDir)) {
    fs.mkdirSync(defaultImportsDir, { recursive: true });
  }
  roots.push(defaultImportsDir);
  roots.push(path.resolve(WORKSPACES_DIR));
  return roots;
}

export function validateLocalImportDirectory(localPath: string): string {
  if (!localPath || localPath.includes('\0')) {
    throw new Error('Ruta local inválida.');
  }
  const resolved = path.resolve(localPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`La ruta local no existe: ${localPath}`);
  }
  const lstat = fs.lstatSync(resolved);
  if (lstat.isSymbolicLink() || !lstat.isDirectory()) {
    throw new Error('La ruta local debe ser un directorio real (sin enlaces simbólicos).');
  }
  const realResolved = fs.realpathSync(resolved);
  const allowedRoots = getAllowedImportRoots().map((r) => (fs.existsSync(r) ? fs.realpathSync(r) : r));
  const allowed = allowedRoots.some(
    (root) => realResolved === root || realResolved.startsWith(root + path.sep),
  );
  if (!allowed) {
    throw new Error(
      `Acceso denegado: la importación local está restringida a ${allowedRoots[0]} (o NOVA_IMPORT_ROOT).`,
    );
  }
  return realResolved;
}

// ---------------------------------------------------------------------------
// 2. Hardened Anti-SSRF (IPv4 + IPv6 + IPv4-Mapped + DNS Rebinding + Redirects)
// ---------------------------------------------------------------------------

function parseIpv4Parts(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => {
    if (!/^\d{1,3}$/.test(p)) return Number.NaN;
    return Number(p);
  });
  if (nums.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return nums as [number, number, number, number];
}

function isBlockedIpv4(parts: [number, number, number, number]): boolean {
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8 ("this" network)
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + broadcast
  return false;
}

function normalizeIpv6ToWords(ip: string): number[] | null {
  const clean = ip.split('%')[0].toLowerCase();
  if (!clean.includes(':')) return null;

  // Handle embedded IPv4 suffix like ::ffff:127.0.0.1
  const lastColon = clean.lastIndexOf(':');
  const tail = clean.slice(lastColon + 1);
  let expanded = clean;
  if (tail.includes('.')) {
    const v4 = parseIpv4Parts(tail);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    expanded = `${clean.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = expanded.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && missing < 0) return null;

  const groups =
    halves.length === 2 ? [...left, ...Array(missing).fill('0'), ...right] : left;
  if (groups.length !== 8) return null;

  const words = groups.map((g) => Number.parseInt(g, 16));
  if (words.some((w) => Number.isNaN(w) || w < 0 || w > 0xffff)) return null;
  return words;
}

export function isPrivateOrMetadataIp(rawIp: string): boolean {
  const ip = rawIp.trim().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  const v4 = parseIpv4Parts(ip);
  if (v4) return isBlockedIpv4(v4);

  if (net.isIPv6(ip)) {
    const words = normalizeIpv6ToWords(ip);
    if (!words) return true;

    const allZero = words.every((w) => w === 0);
    if (allZero) return true; // :: unspecified

    const isLoopback = words.slice(0, 7).every((w) => w === 0) && words[7] === 1;
    if (isLoopback) return true; // ::1

    // ::ffff:0:0/96 IPv4-mapped IPv6 or 64:ff9b::/96 NAT64
    const isMappedV4 = words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff;
    const isCompatibleV4 = words.slice(0, 6).every((w) => w === 0);
    const isNat64 = words[0] === 0x0064 && words[1] === 0xff9b && words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0;
    if (isMappedV4 || isCompatibleV4 || isNat64) {
      const a = (words[6] >> 8) & 0xff;
      const b = words[6] & 0xff;
      const c = (words[7] >> 8) & 0xff;
      const d = words[7] & 0xff;
      return isBlockedIpv4([a, b, c, d]);
    }

    // fc00::/7 Unique local address
    if ((words[0] & 0xfe00) === 0xfc00) return true;
    // fe80::/10 Link-local
    if ((words[0] & 0xffc0) === 0xfe80) return true;
    // ff00::/8 Multicast
    if ((words[0] & 0xff00) === 0xff00) return true;
    return false;
  }

  return true;
}

export interface ValidatedTarget {
  url: URL;
  pinnedIp: string;
  pinnedFamily: 4 | 6;
  dnsMs: number;
}

export async function validateExternalUrlAndResolve(
  rawUrl: string,
  antiSsrfEnabled = true,
  lookupOverride?: (host: string) => Promise<Array<{ address: string; family: number }>>,
): Promise<ValidatedTarget> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Esquema no permitido (${parsed.protocol}) bloqueado por NOVA Shield.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credenciales embebidas en URL bloqueadas por seguridad.');
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (!host) {
    throw new Error('Hostname vacío en URL.');
  }

  const dnsStart = process.hrtime.bigint();
  const ipKind = net.isIP(host);
  let records: Array<{ address: string; family: number }>;
  if (ipKind !== 0) {
    records = [{ address: host, family: ipKind }];
  } else if (lookupOverride) {
    records = await lookupOverride(host);
  } else {
    records = await dns.promises.lookup(host, { all: true, verbatim: true });
  }
  const dnsMs = Number((Number(process.hrtime.bigint() - dnsStart) / 1e6).toFixed(2));

  if (!records || records.length === 0) {
    throw new Error(`No se pudo resolver DNS para ${host}`);
  }

  if (antiSsrfEnabled) {
    for (const rec of records) {
      if (isPrivateOrMetadataIp(rec.address)) {
        throw new Error(
          `Protección Anti-SSRF activada: destino ${host} resolvió a IP no pública (${rec.address}).`,
        );
      }
    }
  }

  const chosen = records[0];
  return {
    url: parsed,
    pinnedIp: chosen.address,
    pinnedFamily: chosen.family === 6 ? 6 : 4,
    dnsMs,
  };
}

export async function ssrfSafeHeadProbe(
  rawUrl: string,
  antiSsrfEnabled = true,
  maxRedirects = 5,
  lookupOverride?: (host: string) => Promise<Array<{ address: string; family: number }>>,
): Promise<{
  finalUrl: string;
  pinnedIp: string;
  dnsMs: number;
  tcpMs: number;
  tlsMs: number | null;
  ttfbMs: number;
  protocol: string;
  statusCode: number;
  redirectsFollowed: number;
}> {
  let currentUrl = rawUrl;
  let totalDnsMs = 0;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validated = await validateExternalUrlAndResolve(currentUrl, antiSsrfEnabled, lookupOverride);
    totalDnsMs += validated.dnsMs;

    const { url, pinnedIp, pinnedFamily } = validated;
    const port = Number(url.port) || (url.protocol === 'https:' ? 443 : 80);

    let tcpMs = 0;
    let tlsMs: number | null = null;
    let alpn = 'http/1.1';

    await new Promise<void>((resolve, reject) => {
      const t0 = process.hrtime.bigint();
      const sock = net.createConnection({ host: pinnedIp, port, family: pinnedFamily, timeout: 4000 }, () => {
        tcpMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
        sock.destroy();
        resolve();
      });
      sock.on('timeout', () => {
        sock.destroy();
        reject(new Error('Timeout TCP'));
      });
      sock.on('error', reject);
    });

    if (url.protocol === 'https:') {
      await new Promise<void>((resolve, reject) => {
        const t0 = process.hrtime.bigint();
        const tsock = tls.connect(
          {
            host: pinnedIp,
            port,
            servername: url.hostname,
            ALPNProtocols: ['h2', 'http/1.1'],
            timeout: 4000,
          },
          () => {
            tlsMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
            if (tsock.alpnProtocol) alpn = tsock.alpnProtocol;
            tsock.destroy();
            resolve();
          },
        );
        tsock.on('timeout', () => {
          tsock.destroy();
          reject(new Error('Timeout TLS'));
        });
        tsock.on('error', reject);
      });
    }

    // Pinned lookup guarantees zero DNS rebinding between validation and HTTP socket connect
    const pinnedLookup = (
      _hostname: string,
      _opts: unknown,
      cb: (err: Error | null, address: string, family: number) => void,
    ) => {
      cb(null, pinnedIp, pinnedFamily);
    };

    const ttfbStart = process.hrtime.bigint();
    const responseMeta = await new Promise<{
      statusCode: number;
      location: string | undefined;
      ttfbMs: number;
    }>((resolve, reject) => {
      const reqOpts = {
        hostname: url.hostname,
        port,
        path: `${url.pathname}${url.search}` || '/',
        method: 'HEAD',
        timeout: 5000,
        lookup: pinnedLookup as unknown as typeof dns.lookup,
        headers: {
          Host: url.host,
          'User-Agent': 'NOVA-Network-Probe/2.0',
        },
      };

      const mod = url.protocol === 'https:' ? https : http;
      const clientReq = mod.request(reqOpts, (res) => {
        const ttfbMs = Number((Number(process.hrtime.bigint() - ttfbStart) / 1e6).toFixed(2));
        res.resume();
        const locHeader = res.headers.location;
        resolve({
          statusCode: res.statusCode ?? 0,
          location: Array.isArray(locHeader) ? locHeader[0] : locHeader,
          ttfbMs,
        });
      });

      clientReq.on('timeout', () => {
        clientReq.destroy(new Error('Timeout HTTP'));
      });
      clientReq.on('error', reject);
      clientReq.end();
    });

    if (
      responseMeta.statusCode >= 300 &&
      responseMeta.statusCode < 400 &&
      responseMeta.location
    ) {
      if (hop === maxRedirects) {
        throw new Error(`Demasiadas redirecciones (> ${maxRedirects}) bloqueadas por NOVA Shield.`);
      }
      currentUrl = new URL(responseMeta.location, url).toString();
      continue;
    }

    return {
      finalUrl: currentUrl,
      pinnedIp,
      dnsMs: Number(totalDnsMs.toFixed(2)),
      tcpMs,
      tlsMs,
      ttfbMs: responseMeta.ttfbMs,
      protocol: alpn,
      statusCode: responseMeta.statusCode,
      redirectsFollowed: hop,
    };
  }

  throw new Error('Límite de redirecciones excedido.');
}
