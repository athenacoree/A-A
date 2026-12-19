import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import type dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { appendChainedAudit, DEFAULT_OWNER_ID, db, NOVA_DATA_DIR } from './db.ts';
import { validateExternalUrlAndResolve } from './security.ts';
import { hashOpaqueToken, signShortLivedToken, verifyShortLivedToken } from './vault.ts';

export const TEMP_AUDITS_DIR = path.join(NOVA_DATA_DIR, 'temp-audits');
fs.mkdirSync(TEMP_AUDITS_DIR, { recursive: true });

export const AUDIT_LIMITS = {
  maxRequestTimeoutMs: 8_000,
  maxTotalTimeoutMs: 30_000,
  maxHtmlBytes: 2 * 1024 * 1024,
  maxAssetBytes: 5 * 1024 * 1024,
  maxTotalBytes: 16 * 1024 * 1024,
  maxSubresources: 40,
  maxRedirects: 5,
  zipTtlMs: 15 * 60 * 1000,
  maxZipEntries: 200,
  maxZipUncompressedBytes: 16 * 1024 * 1024,
  maxCompressionRatio: 100,
};

// Startup & periodic sweep of expired temp audits
export function sweepExpiredAuditTemps(): number {
  let removed = 0;
  const now = Date.now();
  const expiredRows = db
    .prepare('SELECT id, zip_path, zip_expires_at FROM external_site_audits WHERE zip_expires_at IS NOT NULL')
    .all();
  for (const row of expiredRows) {
    const exp = Date.parse(String(row.zip_expires_at));
    if (Number.isNaN(exp) || exp <= now) {
      if (row.zip_path) {
        const zp = String(row.zip_path);
        if (zp.startsWith(TEMP_AUDITS_DIR + path.sep) && fs.existsSync(zp)) {
          fs.rmSync(zp, { force: true });
          removed++;
        }
      }
      db.prepare('UPDATE external_site_audits SET zip_path = NULL, zip_token_hash = NULL, zip_expires_at = NULL WHERE id = ?').run(
        String(row.id),
      );
    }
  }
  // Remove orphaned files older than TTL
  if (fs.existsSync(TEMP_AUDITS_DIR)) {
    for (const name of fs.readdirSync(TEMP_AUDITS_DIR)) {
      const full = path.join(TEMP_AUDITS_DIR, name);
      try {
        const st = fs.lstatSync(full);
        if (now - st.mtimeMs > AUDIT_LIMITS.zipTtlMs) {
          fs.rmSync(full, { recursive: true, force: true });
          removed++;
        }
      } catch {
        // Ignore race
      }
    }
  }
  return removed;
}

// Run startup sweep cleanly
try {
  sweepExpiredAuditTemps();
} catch {
  // Ignore on initial cold start
}

export interface ZipSafetyReport {
  safe: boolean;
  entryCount: number;
  uncompressedBytes: number;
  error: string | null;
}

export function validateZipEntriesSafety(
  entries: Array<{ name: string; uncompressedSize: number; compressedSize: number; isSymlink?: boolean }>,
): ZipSafetyReport {
  if (entries.length > AUDIT_LIMITS.maxZipEntries) {
    return {
      safe: false,
      entryCount: entries.length,
      uncompressedBytes: 0,
      error: `Demasiados archivos en el ZIP (${entries.length} > ${AUDIT_LIMITS.maxZipEntries}).`,
    };
  }

  let totalUncompressed = 0;
  for (const e of entries) {
    if (e.isSymlink) {
      return {
        safe: false,
        entryCount: entries.length,
        uncompressedBytes: totalUncompressed,
        error: `Enlace simbólico bloqueado en ZIP: ${e.name}`,
      };
    }
    const rawName = e.name;
    if (
      !rawName ||
      rawName.includes('\0') ||
      rawName.startsWith('/') ||
      rawName.startsWith('\\') ||
      /^[A-Za-z]:/.test(rawName) ||
      rawName.split(/[/\\]+/).includes('..')
    ) {
      return {
        safe: false,
        entryCount: entries.length,
        uncompressedBytes: totalUncompressed,
        error: `Ruta maliciosa (Zip-Slip) bloqueada: ${rawName}`,
      };
    }
    if (e.compressedSize > 0 && e.uncompressedSize / e.compressedSize > AUDIT_LIMITS.maxCompressionRatio) {
      return {
        safe: false,
        entryCount: entries.length,
        uncompressedBytes: totalUncompressed,
        error: `Ratio de compresión sospechoso (posible bomba ZIP) en ${rawName}.`,
      };
    }
    totalUncompressed += Math.max(0, e.uncompressedSize);
    if (totalUncompressed > AUDIT_LIMITS.maxZipUncompressedBytes) {
      return {
        safe: false,
        entryCount: entries.length,
        uncompressedBytes: totalUncompressed,
        error: `Tamaño descomprimido excede el límite de ${AUDIT_LIMITS.maxZipUncompressedBytes} bytes.`,
      };
    }
  }

  return { safe: true, entryCount: entries.length, uncompressedBytes: totalUncompressed, error: null };
}

export function extractZipSafelyPython(zipFilePath: string, targetDir: string): ZipSafetyReport {
  const realTarget = path.resolve(targetDir);
  fs.mkdirSync(realTarget, { recursive: true });
  const pyScript = `
import json, os, stat, sys, zipfile
zpath, outdir = sys.argv[1], os.path.realpath(sys.argv[2])
entries = []
with zipfile.ZipFile(zpath, 'r') as zf:
  infos = zf.infolist()
  for info in infos:
    mode = (info.external_attr >> 16) & 0o170000
    is_link = (mode == stat.S_IFLNK)
    entries.append({
      "name": info.filename,
      "uncompressedSize": info.file_size,
      "compressedSize": max(info.compress_size, 0),
      "isSymlink": is_link,
    })
  print(json.dumps({"entries": entries}))
`;
  const stdout = execFileSync('python3', ['-c', pyScript, zipFilePath, realTarget], {
    encoding: 'utf8',
    timeout: 8000,
    maxBuffer: 2 * 1024 * 1024,
  });
  const parsed = JSON.parse(stdout) as {
    entries: Array<{ name: string; uncompressedSize: number; compressedSize: number; isSymlink: boolean }>;
  };
  const check = validateZipEntriesSafety(parsed.entries);
  if (!check.safe) return check;

  const extractScript = `
import os, sys, zipfile
zpath, outdir = sys.argv[1], os.path.realpath(sys.argv[2])
with zipfile.ZipFile(zpath, 'r') as zf:
  for info in zf.infolist():
    if info.is_dir():
      continue
    dest = os.path.realpath(os.path.join(outdir, info.filename))
    if not dest.startswith(outdir + os.sep):
      raise ValueError("Zip-Slip blocked")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with zf.open(info, 'r') as src, open(dest, 'wb') as dst:
      dst.write(src.read())
`;
  execFileSync('python3', ['-c', extractScript, zipFilePath, realTarget], {
    timeout: 8000,
  });
  return check;
}

async function fetchBoundedWithSsrfGuard(
  rawUrl: string,
  maxBytes: number,
  timeoutMs: number,
  lookupOverride?: (host: string) => Promise<Array<{ address: string; family: number }>>,
): Promise<{
  finalUrl: string;
  statusCode: number;
  headers: Record<string, string>;
  body: Buffer;
  ttfbMs: number;
  totalMs: number;
}> {
  let currentUrl = rawUrl;
  const startedAll = process.hrtime.bigint();

  for (let hop = 0; hop <= AUDIT_LIMITS.maxRedirects; hop++) {
    const validated = await validateExternalUrlAndResolve(currentUrl, true, lookupOverride);
    const { url, pinnedIp, pinnedFamily } = validated;
    const port = Number(url.port) || (url.protocol === 'https:' ? 443 : 80);

    const pinnedLookup = (
      _hostname: string,
      _opts: unknown,
      cb: (err: Error | null, address: string, family: number) => void,
    ) => cb(null, pinnedIp, pinnedFamily);

    const result = await new Promise<{
      statusCode: number;
      headers: Record<string, string>;
      location: string | undefined;
      body: Buffer;
      ttfbMs: number;
    }>((resolve, reject) => {
      const t0 = process.hrtime.bigint();
      const mod = url.protocol === 'https:' ? https : http;
      const req = mod.request(
        {
          hostname: url.hostname,
          port,
          path: `${url.pathname}${url.search}` || '/',
          method: 'GET',
          timeout: timeoutMs,
          lookup: pinnedLookup as unknown as typeof dns.lookup,
          headers: {
            Host: url.host,
            'User-Agent': 'NOVA-Site-Auditor/3.0',
            'Accept-Encoding': 'identity',
          },
        },
        (res) => {
          const ttfbMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
          const hdrs: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            if (v !== undefined) hdrs[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
          }
          const loc = hdrs['location'];
          if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400 && loc) {
            res.resume();
            resolve({ statusCode: res.statusCode, headers: hdrs, location: loc, body: Buffer.alloc(0), ttfbMs });
            return;
          }
          const chunks: Buffer[] = [];
          let total = 0;
          res.on('data', (ch: Buffer) => {
            total += ch.length;
            if (total > maxBytes) {
              req.destroy(new Error(`Respuesta excedió el límite de ${maxBytes} bytes.`));
              return;
            }
            chunks.push(ch);
          });
          res.on('end', () => {
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: hdrs,
              location: undefined,
              body: Buffer.concat(chunks),
              ttfbMs,
            });
          });
          res.on('error', reject);
        },
      );
      req.on('timeout', () => req.destroy(new Error('Timeout en descarga externa.')));
      req.on('error', reject);
      req.end();
    });

    if (result.statusCode >= 300 && result.statusCode < 400 && result.location) {
      if (hop === AUDIT_LIMITS.maxRedirects) {
        throw new Error(`Demasiadas redirecciones (> ${AUDIT_LIMITS.maxRedirects}).`);
      }
      currentUrl = new URL(result.location, url).toString();
      continue;
    }

    const totalMs = Number((Number(process.hrtime.bigint() - startedAll) / 1e6).toFixed(2));
    return {
      finalUrl: currentUrl,
      statusCode: result.statusCode,
      headers: result.headers,
      body: result.body,
      ttfbMs: result.ttfbMs,
      totalMs,
    };
  }

  throw new Error('Límite de redirecciones alcanzado.');
}

function minifyHtmlSafe(html: string): string {
  return html
    .replace(/<!--(?!\[if)[\s\S]*?-->/g, '')
    .replace(/>\s+</g, '><')
    .trim();
}

export interface SiteAuditFinding {
  severity: 'high' | 'medium' | 'low';
  category: 'security_header' | 'performance' | 'html' | 'hosting_config';
  title: string;
  detail: string;
  scope: 'code_fixable' | 'hosting_managed';
}

export interface AnalyzedSubresource {
  url: string;
  type: 'stylesheet' | 'script' | 'image';
  statusCode: number;
  bytes: number;
}

export interface UnfetchedSubresource {
  url: string;
  type: 'stylesheet' | 'script' | 'image';
  reason: string;
}

export interface ExternalSiteAuditResult {
  id: string;
  targetUrl: string;
  finalUrl: string;
  level: 'analyze' | 'safe' | 'advanced';
  dataKind: 'measured';
  // Unified top-level contract consumed by both Studio and standalone NOVA Portal
  totalBytes: number;
  potentialSavingsBytes: number;
  warnings: string[];
  hostingTier: 'verificado' | 'probable' | 'desconocido';
  detectedHost: string;
  optimizationScope: 'none' | 'html_only';
  optimizationScopeNote: string;
  analyzedResources: AnalyzedSubresource[];
  skippedResources: UnfetchedSubresource[];
  failedResources: UnfetchedSubresource[];
  measured: {
    statusCode: number;
    ttfbMs: number;
    totalMs: number;
    rawHtmlBytes: number;
    optimizedHtmlBytes: number;
    totalMeasuredBytes: number;
    compressionHeader: string | null;
    subresourcesDetected: number;
    subresourcesAnalyzed: number;
    subresourcesFailed: number;
    securityHeadersPresent: string[];
    securityHeadersMissing: string[];
    checkedAt: string;
  };
  estimates: {
    dataKind: 'estimate';
    note: string;
  };
  findings: SiteAuditFinding[];
  downloadToken: string | null;
  downloadPath: string | null;
  downloadExpiresAt: string | null;
}

function detectHostingTierFromHeaders(headers: Record<string, string>): {
  hostingTier: 'verificado' | 'probable' | 'desconocido';
  detectedHost: string;
} {
  const server = (headers['server'] || '').toLowerCase();
  if (headers['x-vercel-id'] || server.includes('vercel')) {
    return { hostingTier: 'verificado', detectedHost: 'vercel' };
  }
  if (headers['x-nf-request-id'] || server.includes('netlify')) {
    return { hostingTier: 'verificado', detectedHost: 'netlify' };
  }
  if (headers['x-render-origin-server'] || headers['rndr-id']) {
    return { hostingTier: 'verificado', detectedHost: 'render' };
  }
  if (server.includes('github.com') && headers['x-github-request-id']) {
    return { hostingTier: 'verificado', detectedHost: 'github_pages' };
  }
  if (headers['cf-ray'] && server.includes('cloudflare')) {
    return { hostingTier: 'probable', detectedHost: 'cloudflare_pages' };
  }
  return { hostingTier: 'desconocido', detectedHost: 'unknown' };
}

function extractSubresourceRefs(html: string, baseUrl: string): Array<{ url: string; type: 'stylesheet' | 'script' | 'image' }> {
  const refs: Array<{ url: string; type: 'stylesheet' | 'script' | 'image' }> = [];
  const seen = new Set<string>();
  const addRef = (raw: string | undefined, type: 'stylesheet' | 'script' | 'image') => {
    const clean = (raw || '').trim();
    if (!clean || seen.has(clean)) return;
    seen.add(clean);
    refs.push({ url: clean, type });
  };
  for (const m of html.matchAll(/<link\b[^>]*rel=["']stylesheet["'][^>]*href=["']([^"']+)["'][^>]*>/gi)) {
    addRef(m[1], 'stylesheet');
  }
  for (const m of html.matchAll(/<script\b[^>]*src=["']([^"']+)["'][^>]*>/gi)) {
    addRef(m[1], 'script');
  }
  for (const m of html.matchAll(/<img\b[^>]*src=["']([^"']+)["'][^>]*>/gi)) {
    addRef(m[1], 'image');
  }
  return refs.slice(0, AUDIT_LIMITS.maxSubresources).map((r) => {
    if (r.url.startsWith('data:') || r.url.startsWith('blob:') || r.url.startsWith('javascript:')) {
      return r;
    }
    try {
      return { url: new URL(r.url, baseUrl).toString(), type: r.type };
    } catch {
      return r;
    }
  });
}

export async function runExternalSiteAudit(input: {
  url: string;
  level?: 'analyze' | 'safe' | 'advanced';
  ownerId?: string;
  lookupOverride?: (host: string) => Promise<Array<{ address: string; family: number }>>;
}): Promise<ExternalSiteAuditResult> {
  const ownerId = input.ownerId || DEFAULT_OWNER_ID;
  const level = input.level || 'safe';

  const fetched = await fetchBoundedWithSsrfGuard(
    input.url,
    AUDIT_LIMITS.maxHtmlBytes,
    AUDIT_LIMITS.maxRequestTimeoutMs,
    input.lookupOverride,
  );

  const html = fetched.body.toString('utf8');
  const rawHtmlBytes = fetched.body.length;
  const findings: SiteAuditFinding[] = [];
  const warnings: string[] = [];

  const securityChecks = [
    'content-security-policy',
    'strict-transport-security',
    'x-content-type-options',
    'x-frame-options',
    'referrer-policy',
  ];
  const present: string[] = [];
  const missing: string[] = [];
  for (const h of securityChecks) {
    if (fetched.headers[h]) present.push(h);
    else {
      missing.push(h);
      findings.push({
        severity: h === 'strict-transport-security' || h === 'content-security-policy' ? 'high' : 'medium',
        category: 'security_header',
        title: `Cabecera ausente: ${h}`,
        detail: `Añade ${h} en tu proveedor de hosting (GitHub Pages tiene límites; Netlify/Vercel/Cloudflare permiten configurarla).`,
        scope: 'hosting_managed',
      });
    }
  }

  const compressionHeader = fetched.headers['content-encoding'] || null;
  if (!compressionHeader) {
    findings.push({
      severity: 'medium',
      category: 'hosting_config',
      title: 'Sin cabecera Content-Encoding en respuesta directa',
      detail: 'Habilita Brotli o Gzip en tu hosting o CDN para reducir el peso en red.',
      scope: 'hosting_managed',
    });
  }

  const imgMatches = html.match(/<img\b[^>]*>/gi) || [];
  const imgsWithoutLazy = imgMatches.filter((t) => !/loading=/i.test(t)).length;
  if (imgsWithoutLazy > 1) {
    findings.push({
      severity: 'medium',
      category: 'performance',
      title: `${imgsWithoutLazy} imagen(es) sin loading="lazy"`,
      detail: 'Las imágenes fuera del primer pantallazo pueden diferirse para acelerar la carga inicial.',
      scope: 'code_fixable',
    });
  }

  // Real bounded subresource inspection with SSRF guard
  const extractedRefs = extractSubresourceRefs(html, fetched.finalUrl);
  const subresourcesDetected = extractedRefs.length;
  const analyzedResources: AnalyzedSubresource[] = [];
  const skippedResources: UnfetchedSubresource[] = [];
  const failedResources: UnfetchedSubresource[] = [];
  const deadline = Date.now() + AUDIT_LIMITS.maxTotalTimeoutMs;
  let totalBytes = rawHtmlBytes;
  const MAX_FETCH_SUBRESOURCES = 12;

  for (const ref of extractedRefs) {
    if (ref.url.startsWith('data:') || ref.url.startsWith('blob:')) {
      skippedResources.push({ url: ref.url.slice(0, 80), type: ref.type, reason: 'URI inline (no descargable).' });
      continue;
    }
    if (!ref.url.startsWith('http://') && !ref.url.startsWith('https://')) {
      skippedResources.push({ url: ref.url, type: ref.type, reason: 'Esquema no HTTP/HTTPS.' });
      continue;
    }
    if (analyzedResources.length + failedResources.length >= MAX_FETCH_SUBRESOURCES) {
      skippedResources.push({ url: ref.url, type: ref.type, reason: `Límite de ${MAX_FETCH_SUBRESOURCES} subrecursos descargados por auditoría.` });
      continue;
    }
    if (Date.now() > deadline || totalBytes >= AUDIT_LIMITS.maxTotalBytes) {
      skippedResources.push({ url: ref.url, type: ref.type, reason: 'Presupuesto de tiempo o bytes alcanzado.' });
      continue;
    }
    try {
      const remaining = Math.min(AUDIT_LIMITS.maxAssetBytes, AUDIT_LIMITS.maxTotalBytes - totalBytes);
      const subRes = await fetchBoundedWithSsrfGuard(
        ref.url,
        remaining,
        Math.min(4_000, Math.max(1_000, deadline - Date.now())),
        input.lookupOverride,
      );
      totalBytes += subRes.body.length;
      if (subRes.statusCode >= 200 && subRes.statusCode < 400) {
        analyzedResources.push({
          url: subRes.finalUrl,
          type: ref.type,
          statusCode: subRes.statusCode,
          bytes: subRes.body.length,
        });
      } else {
        failedResources.push({
          url: ref.url,
          type: ref.type,
          reason: `HTTP ${subRes.statusCode}`,
        });
      }
    } catch (err) {
      failedResources.push({
        url: ref.url,
        type: ref.type,
        reason: err instanceof Error ? err.message : 'Error descargando recurso',
      });
    }
  }

  const optimizedHtml = level === 'analyze' ? html : minifyHtmlSafe(html);
  const optimizedHtmlBytes = Buffer.byteLength(optimizedHtml, 'utf8');
  const potentialSavingsBytes = Math.max(0, rawHtmlBytes - optimizedHtmlBytes);
  const optimizationScope: ExternalSiteAuditResult['optimizationScope'] =
    level === 'analyze' ? 'none' : 'html_only';
  const optimizationScopeNote =
    level === 'analyze'
      ? 'Modo solo lectura: no se generó archivo modificado.'
      : 'Alcance real: únicamente se minificó el documento HTML. Los subrecursos CSS, JS e imágenes fueron inventariados y medidos por separado, no recompilados.';

  warnings.push(optimizationScopeNote);
  if (failedResources.length > 0) {
    warnings.push(`${failedResources.length} subrecurso(s) no pudieron descargarse (bloqueados por seguridad, timeout o error HTTP).`);
  }
  if (skippedResources.length > 0) {
    warnings.push(`${skippedResources.length} subrecurso(s) se omitieron por límites de auditoría o esquema inline.`);
  }

  const { hostingTier, detectedHost } = detectHostingTierFromHeaders(fetched.headers);

  const auditId = `audurl_${crypto.randomUUID().slice(0, 10)}`;
  let downloadToken: string | null = null;
  let downloadPath: string | null = null;
  let downloadExpiresAt: string | null = null;
  let zipPath: string | null = null;
  let zipTokenHash: string | null = null;

  if (level !== 'analyze') {
    const workDir = path.join(TEMP_AUDITS_DIR, auditId);
    fs.mkdirSync(workDir, { recursive: true });
    fs.writeFileSync(path.join(workDir, 'index.html'), optimizedHtml, 'utf8');
    fs.writeFileSync(path.join(workDir, 'original.html'), html, 'utf8');
    fs.writeFileSync(
      path.join(workDir, 'nova-report.json'),
      JSON.stringify(
        {
          auditId,
          targetUrl: input.url,
          finalUrl: fetched.finalUrl,
          optimizationScope,
          optimizationScopeNote,
          rawHtmlBytes,
          optimizedHtmlBytes,
          totalMeasuredBytes: totalBytes,
          potentialSavingsBytes,
          analyzedResources,
          skippedResources,
          failedResources,
          findings,
          generatedAt: new Date().toISOString(),
        },
        null,
        2,
      ),
      'utf8',
    );
    zipPath = path.join(TEMP_AUDITS_DIR, `${auditId}.zip`);
    execFileSync(
      'python3',
      [
        '-c',
        `import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as zf:
  for name in os.listdir(src):
    zf.write(os.path.join(src, name), arcname=name)
`,
        workDir,
        zipPath,
      ],
      { timeout: 8000 },
    );
    fs.rmSync(workDir, { recursive: true, force: true });

    const signed = signShortLivedToken({ auditId, ownerId }, AUDIT_LIMITS.zipTtlMs);
    downloadToken = signed.token;
    downloadPath = `/api/public-audit/download/${signed.token}`;
    downloadExpiresAt = signed.expiresAt;
    zipTokenHash = signed.tokenHash;
  }

  const nowIso = new Date().toISOString();
  const measured = {
    statusCode: fetched.statusCode,
    ttfbMs: fetched.ttfbMs,
    totalMs: fetched.totalMs,
    rawHtmlBytes,
    optimizedHtmlBytes,
    totalMeasuredBytes: totalBytes,
    compressionHeader,
    subresourcesDetected,
    subresourcesAnalyzed: analyzedResources.length,
    subresourcesFailed: failedResources.length,
    securityHeadersPresent: present,
    securityHeadersMissing: missing,
    checkedAt: nowIso,
  };
  const estimates = {
    dataKind: 'estimate' as const,
    note: 'Solo se mide el HTML minificado y los subrecursos descargados. Los ahorros totales en producción dependen además de WebP/esbuild/Brotli/HTTP2/CDN.',
  };

  db.prepare(`
    INSERT INTO external_site_audits (
      id, owner_id, target_url, final_url, level, measured_json, estimates_json,
      findings_json, zip_path, zip_token_hash, zip_expires_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    auditId,
    ownerId,
    input.url,
    fetched.finalUrl,
    level,
    JSON.stringify(measured),
    JSON.stringify(estimates),
    JSON.stringify(findings),
    zipPath,
    zipTokenHash,
    downloadExpiresAt,
    nowIso,
  );

  appendChainedAudit({
    ownerId,
    actor: ownerId,
    action: 'external_site_audit',
    summary: `Auditoría externa (${level}, ${optimizationScope}) en ${fetched.finalUrl}: HTML ${rawHtmlBytes}B → ${optimizedHtmlBytes}B, total medido ${totalBytes}B.`,
    details: { auditId, targetUrl: input.url, statusCode: fetched.statusCode, analyzedCount: analyzedResources.length, failedCount: failedResources.length },
  });

  return {
    id: auditId,
    targetUrl: input.url,
    finalUrl: fetched.finalUrl,
    level,
    dataKind: 'measured',
    totalBytes,
    potentialSavingsBytes,
    warnings,
    hostingTier,
    detectedHost,
    optimizationScope,
    optimizationScopeNote,
    analyzedResources,
    skippedResources,
    failedResources,
    measured,
    estimates,
    findings,
    downloadToken,
    downloadPath,
    downloadExpiresAt,
  };
}

export function resolveAuditZipDownload(token: string): { filePath: string; auditId: string } | null {
  const payload = verifyShortLivedToken<{ auditId?: string; ownerId?: string }>(token);
  if (!payload || !payload.auditId) return null;
  const tokenHash = hashOpaqueToken(token);
  const row = db
    .prepare('SELECT id, zip_path, zip_token_hash, zip_expires_at FROM external_site_audits WHERE id = ?')
    .get(payload.auditId);
  if (!row || !row.zip_path || !row.zip_token_hash || !row.zip_expires_at) return null;
  if (String(row.zip_token_hash) !== tokenHash) return null;
  if (Date.now() > Date.parse(String(row.zip_expires_at))) {
    sweepExpiredAuditTemps();
    return null;
  }
  const zipPath = String(row.zip_path);
  if (!zipPath.startsWith(TEMP_AUDITS_DIR + path.sep) || !fs.existsSync(zipPath)) return null;
  return { filePath: zipPath, auditId: String(row.id) };
}
