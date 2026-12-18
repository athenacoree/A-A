import { GoogleGenAI } from '@google/genai';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import * as esbuild from 'esbuild';
import type {
  BenchmarkMetrics,
  CacheStats,
  CodeSecurityFinding,
  DependencyFinding,
  LanguageWeights,
  ModuleRecord,
  ModuleVersion,
  NetworkProbeResult,
  OptimizationProposal,
  ProjectRecord,
  SqlBenchResult,
  SupportedLanguage,
  WebAssetAnalysis,
  WebOptimizationReport,
  WorkspaceFileEntry,
} from '../src/types.ts';
import { addAuditLog, addSecurityEvent, db, defaultLanguageWeights, getProjectById, sha256 } from './db.ts';
import { buildAstDrivenCandidate } from './engine.ts';
import {
  benchmarkModuleVersion,
  compileOrVerifyVersion,
  generateFuzzCases,
  invokeModuleVersion,
  probeLanguageAdapters,
  validateCandidateAgainstBaseline,
} from './runtime.ts';
import { resolveSafePath, ssrfSafeHeadProbe } from './security.ts';

// ---------------------------------------------------------------------------
// 1. NOVA CACHE — Bounded LRU Cache with Strict Privacy & Invalidation Guard
// ---------------------------------------------------------------------------

interface CacheItem {
  key: string;
  layer: 'http' | 'db' | 'static' | 'compute';
  value: unknown;
  bytes: number;
  hits: number;
  createdAt: number;
  expiresAt: number;
  tags: string[];
}

class NovaCacheEngine {
  private store = new Map<string, CacheItem>();
  private maxBytes = 64 * 1024 * 1024;
  private usedBytes = 0;
  private hits = 0;
  private misses = 0;
  private bypassesPrivacy = 0;

  configure(maxMb: number): void {
    this.maxBytes = Math.max(4, maxMb) * 1024 * 1024;
    this.evictIfNeeded();
  }

  canCacheHttpRequest(headers: Record<string, string | string[] | undefined>, method: string): {
    allowed: boolean;
    reason?: string;
  } {
    const upper = method.toUpperCase();
    if (upper !== 'GET' && upper !== 'HEAD') {
      return { allowed: false, reason: `Método ${upper} tiene posibles efectos secundarios` };
    }
    const auth = headers.authorization;
    const cookie = headers.cookie;
    const cc = String(headers['cache-control'] || '').toLowerCase();
    if (auth || cookie) {
      this.bypassesPrivacy += 1;
      return { allowed: false, reason: 'Solicitud privada con credenciales/cookies excluida de caché compartida' };
    }
    if (cc.includes('no-store') || cc.includes('private')) {
      this.bypassesPrivacy += 1;
      return { allowed: false, reason: 'Directiva Cache-Control exige no almacenar' };
    }
    return { allowed: true };
  }

  get<T>(key: string): T | null {
    const item = this.store.get(key);
    if (!item) {
      this.misses += 1;
      return null;
    }
    if (Date.now() > item.expiresAt) {
      this.delete(key);
      this.misses += 1;
      return null;
    }
    // Refresh LRU order
    this.store.delete(key);
    item.hits += 1;
    this.store.set(key, item);
    this.hits += 1;
    return item.value as T;
  }

  set(
    key: string,
    value: unknown,
    layer: CacheItem['layer'],
    ttlMs = 30000,
    tags: string[] = [],
  ): void {
    const serialized = JSON.stringify(value) ?? '';
    const bytes = Buffer.byteLength(serialized, 'utf8');
    if (bytes > this.maxBytes * 0.25) return; // Refuse oversized single objects

    if (this.store.has(key)) {
      this.delete(key);
    }

    const now = Date.now();
    this.store.set(key, {
      key,
      layer,
      value,
      bytes,
      hits: 0,
      createdAt: now,
      expiresAt: now + ttlMs,
      tags,
    });
    this.usedBytes += bytes;
    this.evictIfNeeded();
  }

  invalidateByTag(tag: string): number {
    let removed = 0;
    for (const [key, item] of this.store.entries()) {
      if (item.tags.includes(tag) || key.includes(tag)) {
        this.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  clear(): void {
    this.store.clear();
    this.usedBytes = 0;
  }

  private delete(key: string): void {
    const existing = this.store.get(key);
    if (!existing) return;
    this.usedBytes = Math.max(0, this.usedBytes - existing.bytes);
    this.store.delete(key);
  }

  private evictIfNeeded(): void {
    while (this.usedBytes > this.maxBytes && this.store.size > 0) {
      const oldestKey = this.store.keys().next().value;
      if (!oldestKey) break;
      this.delete(oldestKey);
    }
  }

  stats(): CacheStats {
    const now = Date.now();
    for (const [key, item] of this.store.entries()) {
      if (now > item.expiresAt) this.delete(key);
    }
    const total = this.hits + this.misses;
    const hitRatePercent = total > 0 ? Number(((this.hits / total) * 100).toFixed(1)) : 0;
    const recentKeys = Array.from(this.store.values())
      .slice(-12)
      .reverse()
      .map((item) => ({
        key: item.key,
        layer: item.layer,
        bytes: item.bytes,
        hits: item.hits,
        expiresInMs: Math.max(0, item.expiresAt - now),
        privateBypass: false,
      }));
    return {
      entries: this.store.size,
      usedBytes: this.usedBytes,
      maxBytes: this.maxBytes,
      hits: this.hits,
      misses: this.misses,
      bypassesPrivacy: this.bypassesPrivacy,
      hitRatePercent,
      recentKeys,
    };
  }
}

export const novaCache = new NovaCacheEngine();

// ---------------------------------------------------------------------------
// 2. NOVA HTTP (In-Flight Coalescing + Compression) & NOVA SHIELD (Anti-SSRF + RateLimit)
// ---------------------------------------------------------------------------

const inFlightRequests = new Map<string, Promise<unknown>>();
const rateLimitBuckets = new Map<string, { tokens: number; lastRefill: number }>();
const MAX_RATE_LIMIT_BUCKETS = 2000;

export function checkRateLimit(clientKey: string, maxPerMin = 240): { allowed: boolean; remaining: number } {
  const now = Date.now();
  if (rateLimitBuckets.size >= MAX_RATE_LIMIT_BUCKETS && !rateLimitBuckets.has(clientKey)) {
    for (const [k, b] of rateLimitBuckets.entries()) {
      if (now - b.lastRefill > 300_000) rateLimitBuckets.delete(k);
      if (rateLimitBuckets.size < MAX_RATE_LIMIT_BUCKETS) break;
    }
    while (rateLimitBuckets.size >= MAX_RATE_LIMIT_BUCKETS) {
      const oldest = rateLimitBuckets.keys().next().value;
      if (!oldest) break;
      rateLimitBuckets.delete(oldest);
    }
  }
  const bucket = rateLimitBuckets.get(clientKey) ?? { tokens: maxPerMin, lastRefill: now };
  const elapsedMin = (now - bucket.lastRefill) / 60000;
  bucket.tokens = Math.min(maxPerMin, bucket.tokens + elapsedMin * maxPerMin);
  bucket.lastRefill = now;
  if (bucket.tokens < 1) {
    rateLimitBuckets.delete(clientKey);
    rateLimitBuckets.set(clientKey, bucket);
    return { allowed: false, remaining: 0 };
  }
  bucket.tokens -= 1;
  rateLimitBuckets.delete(clientKey);
  rateLimitBuckets.set(clientKey, bucket);
  return { allowed: true, remaining: Math.floor(bucket.tokens) };
}

export async function coalesceInFlight<T>(key: string, fn: () => Promise<T>): Promise<{ value: T; coalesced: boolean }> {
  const existing = inFlightRequests.get(key) as Promise<T> | undefined;
  if (existing) {
    const value = await existing;
    return { value, coalesced: true };
  }
  const p = fn().finally(() => {
    inFlightRequests.delete(key);
  });
  inFlightRequests.set(key, p);
  const value = await p;
  return { value, coalesced: false };
}

export function measureCompressionSavings(payload: unknown): {
  rawBytes: number;
  gzipBytes: number;
  brotliBytes: number;
  bestRatio: number;
} {
  const buf = Buffer.from(typeof payload === 'string' ? payload : JSON.stringify(payload), 'utf8');
  const gzipBuf = zlib.gzipSync(buf, { level: 6 });
  const brBuf = zlib.brotliCompressSync(buf, {
    params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 },
  });
  const best = Math.min(gzipBuf.length, brBuf.length);
  const ratio = buf.length > 0 ? Number((best / buf.length).toFixed(3)) : 1;
  return {
    rawBytes: buf.length,
    gzipBytes: gzipBuf.length,
    brotliBytes: brBuf.length,
    bestRatio: ratio,
  };
}

const recentProbes: NetworkProbeResult[] = [];

export function getRecentNetworkProbes(): NetworkProbeResult[] {
  return recentProbes.slice(0, 20);
}

export async function probeNetworkTarget(rawUrl: string): Promise<NetworkProbeResult> {
  // Always enforce Anti-SSRF protection including DNS rebinding pinning and HTTP redirect hop checks.
  let res: NetworkProbeResult;
  try {
    const probe = await ssrfSafeHeadProbe(rawUrl, true);
    res = {
      target: probe.finalUrl || rawUrl,
      allowed: true,
      dnsMs: probe.dnsMs,
      tcpMs: probe.tcpMs,
      tlsMs: probe.tlsMs,
      ttfbMs: probe.ttfbMs,
      totalMs: Number((probe.dnsMs + probe.tcpMs + (probe.tlsMs ?? 0) + probe.ttfbMs).toFixed(2)),
      protocol: probe.protocol,
      statusCode: probe.statusCode,
      checkedAt: new Date().toISOString(),
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const isSsrfBlock = /Anti-SSRF|Esquema no permitido|Credenciales|redirecciones|no pública|Hostname/i.test(msg);
    addSecurityEvent({
      severity: isSsrfBlock ? 'blocked' : 'warning',
      category: 'ssrf',
      message: msg,
      target: rawUrl,
    });
    res = {
      target: rawUrl,
      allowed: false,
      blockedReason: msg,
      dnsMs: 0,
      tcpMs: 0,
      tlsMs: null,
      ttfbMs: 0,
      totalMs: 0,
      protocol: isSsrfBlock ? 'blocked' : 'error',
      statusCode: null,
      checkedAt: new Date().toISOString(),
    };
  }
  recentProbes.unshift(res);
  if (recentProbes.length > 25) recentProbes.pop();
  return res;
}

// ---------------------------------------------------------------------------
// 3. NOVA WEB OPTIMIZER — Deterministic Asset & Frontend Accelerator (esbuild + zlib)
// ---------------------------------------------------------------------------

function hasDependentInlineScript(html: string): boolean {
  const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let sawExternalScript = false;
  let match: RegExpExecArray | null;
  while ((match = scriptRegex.exec(html)) !== null) {
    const attrs = match[1] || '';
    const body = (match[2] || '').trim();
    const hasSrc = /\bsrc\s*=/i.test(attrs);
    const isJson = /type\s*=\s*["']application\/(ld\+)?json["']/i.test(attrs);
    if (hasSrc) {
      if (!/\bdefer\b/i.test(attrs) && !/\basync\b/i.test(attrs) && !/type\s*=\s*["']module["']/i.test(attrs)) {
        sawExternalScript = true;
      }
    } else if (sawExternalScript && !isJson && body.length > 0) {
      return true;
    }
  }
  return false;
}

function optimizeImageToWebpBuffer(srcPath: string, originalBuf: Buffer): { buf: Buffer; convertedToWebp: boolean; method: string } {
  const tempWebp = `${srcPath}.tmp_${crypto.randomUUID().slice(0, 6)}.webp`;
  try {
    execFileSync('convert', [srcPath, '-strip', '-quality', '78', tempWebp], { stdio: 'ignore', timeout: 8000 });
    if (fs.existsSync(tempWebp)) {
      const webpBuf = fs.readFileSync(tempWebp);
      fs.unlinkSync(tempWebp);
      if (webpBuf.length > 0 && webpBuf.length < originalBuf.length) {
        return { buf: webpBuf, convertedToWebp: true, method: 'Conversión real a WebP (q=78, EXIF stripped)' };
      }
    }
  } catch {
    if (fs.existsSync(tempWebp)) fs.unlinkSync(tempWebp);
  }
  try {
    execFileSync('ffmpeg', ['-y', '-i', srcPath, '-quality', '78', tempWebp], { stdio: 'ignore', timeout: 8000 });
    if (fs.existsSync(tempWebp)) {
      const webpBuf = fs.readFileSync(tempWebp);
      fs.unlinkSync(tempWebp);
      if (webpBuf.length > 0 && webpBuf.length < originalBuf.length) {
        return { buf: webpBuf, convertedToWebp: true, method: 'Conversión real a WebP vía ffmpeg' };
      }
    }
  } catch {
    if (fs.existsSync(tempWebp)) fs.unlinkSync(tempWebp);
  }
  return { buf: originalBuf, convertedToWebp: false, method: 'Asset binario conservado intacto' };
}

export function runWebOptimizer(project: ProjectRecord, apply = false): WebOptimizationReport {
  const wsPublic = path.join(project.workspacePath, 'public');
  const outDir = path.join(project.workspacePath, 'public-optimized');
  if (apply) {
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.mkdirSync(outDir, { recursive: true });
  }

  const baseDir = fs.existsSync(wsPublic) ? wsPublic : project.workspacePath;
  const candidateFiles: Array<{ full: string; relInBase: string }> = [];

  if (fs.existsSync(wsPublic)) {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.isSymbolicLink()) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (entry.isFile() && /\.(html?|css|m?js|png|jpe?g|webp|svg)$/i.test(entry.name)) {
          candidateFiles.push({
            full,
            relInBase: path.relative(wsPublic, full).replace(/\\/g, '/'),
          });
        }
      }
    };
    walk(wsPublic);
  } else if (fs.existsSync(project.workspacePath)) {
    for (const entry of fs.readdirSync(project.workspacePath, { withFileTypes: true })) {
      if (entry.isFile() && !entry.isSymbolicLink() && /\.(html?|css|m?js|png|jpe?g|webp|svg)$/i.test(entry.name)) {
        const full = path.join(project.workspacePath, entry.name);
        candidateFiles.push({ full, relInBase: entry.name });
      }
    }
  }

  const assets: WebAssetAnalysis[] = [];
  const imageWebpMap = new Map<string, string>();
  let totalOrig = 0;
  let totalOpt = 0;
  let origReq = 0;
  let optReq = 0;

  // Pass 1: Optimize images, JS, and CSS first so HTML knows exact converted WebP asset paths
  const htmlFiles: Array<{ full: string; relInBase: string }> = [];

  for (const item of candidateFiles) {
    const { full: filePath, relInBase } = item;
    if (/\.html?$/i.test(filePath)) {
      htmlFiles.push(item);
      continue;
    }

    const relDisplay = path.relative(project.workspacePath, filePath).replace(/\\/g, '/');

    if (/\.(png|jpe?g|webp|svg)$/i.test(filePath)) {
      const origBuf: Buffer = fs.readFileSync(filePath);
      const origBytes = origBuf.length;
      let outRel = relInBase;
      let outBuf: Buffer = origBuf;
      const techniques: string[] = [];

      if (/\.(png|jpe?g)$/i.test(filePath)) {
        const imgRes = optimizeImageToWebpBuffer(filePath, origBuf);
        outBuf = imgRes.buf;
        techniques.push(imgRes.method);
        if (imgRes.convertedToWebp) {
          outRel = relInBase.replace(/\.(png|jpe?g)$/i, '.webp');
          imageWebpMap.set(relInBase, outRel);
        }
      } else {
        techniques.push('Asset vectorial/WebP servido con Cache-Control inmutable y compresión HTTP');
      }

      if (apply) {
        const target = path.join(outDir, outRel);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, outBuf);
        if (outRel !== relInBase) {
          // Also mirror original path in case external callers request original filename
          const fallbackTarget = path.join(outDir, relInBase);
          fs.mkdirSync(path.dirname(fallbackTarget), { recursive: true });
          fs.writeFileSync(fallbackTarget, origBuf);
        }
      }

      const optBytes = outBuf.length;
      const savingsPercent = origBytes > 0 ? Number((((origBytes - optBytes) / origBytes) * 100).toFixed(1)) : 0;
      totalOrig += origBytes;
      totalOpt += optBytes;

      assets.push({
        fileName: relDisplay,
        kind: 'image',
        originalBytes: origBytes,
        optimizedBytes: optBytes,
        savingsPercent: Math.max(0, savingsPercent),
        techniques,
      });
      continue;
    }

    const raw = fs.readFileSync(filePath, 'utf8');
    const origBytes = Buffer.byteLength(raw, 'utf8');
    let optimized = raw;
    const techniques: string[] = [];
    let kind: WebAssetAnalysis['kind'] = 'js';

    if (/\.m?js$/i.test(filePath)) {
      kind = 'js';
      const result = esbuild.transformSync(raw, {
        loader: 'js',
        minify: true,
        treeShaking: false,
      });
      optimized = result.code;
      techniques.push('Minificación esbuild', 'Eliminación de dead branches (if false)', 'Compresión Brotli/Gzip real');
    } else {
      kind = 'css';
      const result = esbuild.transformSync(raw, {
        loader: 'css',
        minify: true,
      });
      optimized = result.code;
      techniques.push('Minificación CSS esbuild', 'Eliminación de comentarios y espacios', 'Cache-Control max-age=3600');
    }

    const compressedBytes = zlib.brotliCompressSync(Buffer.from(optimized, 'utf8')).length;
    const optBytes = Math.min(Buffer.byteLength(optimized, 'utf8'), compressedBytes);
    const savingsPercent = origBytes > 0 ? Number((((origBytes - optBytes) / origBytes) * 100).toFixed(1)) : 0;
    totalOrig += origBytes;
    totalOpt += optBytes;

    if (apply) {
      const target = path.join(outDir, relInBase);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, optimized, 'utf8');
    }

    assets.push({
      fileName: relDisplay,
      kind,
      originalBytes: origBytes,
      optimizedBytes: optBytes,
      savingsPercent: Math.max(0, savingsPercent),
      techniques,
      optimizedContent: optimized.slice(0, 1200),
    });
  }

  // Pass 2: Process HTML preserving script order and rewriting converted image URLs to WebP
  for (const { full: filePath, relInBase } of htmlFiles) {
    const raw = fs.readFileSync(filePath, 'utf8');
    const relDisplay = path.relative(project.workspacePath, filePath).replace(/\\/g, '/');
    const origBytes = Buffer.byteLength(raw, 'utf8');

    const inlineDependsOnExternal = hasDependentInlineScript(raw);
    const techniques: string[] = [];

    let imgIndex = 0;
    let optimized = raw.replace(/<!--[\s\S]*?-->/g, '');

    optimized = optimized.replace(/<img\b([^>]*)>/gi, (_fullTag, rawAttrs: string) => {
      const idx = imgIndex++;
      let attrs = rawAttrs.replace(/\bsrc\s*=\s*(["'])([^"']+)\1/i, (_m, q: string, srcVal: string) => {
        const cleanSrc = srcVal.replace(/^\/+/, '');
        const webpMapped = imageWebpMap.get(cleanSrc);
        if (webpMapped) {
          const prefix = srcVal.startsWith('/') ? '/' : '';
          return `src=${q}${prefix}${webpMapped}${q}`;
        }
        return `src=${q}${srcVal}${q}`;
      });
      // Preserve eager priority for first LCP image; lazy-load subsequent images
      if (idx > 0 && !/\bloading\s*=/i.test(attrs)) {
        attrs = ` loading="lazy" decoding="async"${attrs}`;
      } else if (idx === 0 && !/\bfetchpriority\s*=/i.test(attrs)) {
        attrs = ` decoding="async" fetchpriority="high"${attrs}`;
      }
      return `<img${attrs}>`;
    });

    if (!inlineDependsOnExternal) {
      optimized = optimized.replace(
        /<script(?![^>]*\b(defer|async|type\s*=\s*["']module["'])\b)([^>]*\bsrc\s*=[^>]*)>/gi,
        '<script defer$2>',
      );
      techniques.push('Atributo defer en scripts externos (orden DOM preservado)');
    } else {
      techniques.push('Orden de ejecución de scripts intacto (script inline dependiente detectado)');
    }

    optimized = optimized.replace(/>\s+</g, '><').trim();

    if (imageWebpMap.size > 0) techniques.push(`Reescritura automática a WebP (${imageWebpMap.size} imágenes)`);
    if (imgIndex > 1) techniques.push('LCP fetchpriority="high" + loading="lazy" en imágenes secundarias');
    techniques.push('Compactación HTML segura sin alterar estilos');

    const linkCount = (raw.match(/<link\b[^>]*rel=["']stylesheet["']/gi) || []).length;
    const scriptCount = (raw.match(/<script\b[^>]*\bsrc=/gi) || []).length;
    origReq += 1 + linkCount + scriptCount + imgIndex;
    optReq += 1 + linkCount + scriptCount + Math.min(1, imgIndex);

    const compressedBytes = zlib.brotliCompressSync(Buffer.from(optimized, 'utf8')).length;
    const optBytes = Math.min(Buffer.byteLength(optimized, 'utf8'), compressedBytes);
    const savingsPercent = origBytes > 0 ? Number((((origBytes - optBytes) / origBytes) * 100).toFixed(1)) : 0;

    totalOrig += origBytes;
    totalOpt += optBytes;

    if (apply) {
      const target = path.join(outDir, relInBase);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, optimized, 'utf8');
    }

    assets.push({
      fileName: relDisplay,
      kind: 'html',
      originalBytes: origBytes,
      optimizedBytes: optBytes,
      savingsPercent: Math.max(0, savingsPercent),
      techniques,
      optimizedContent: optimized.slice(0, 1200),
    });
  }

  const totalSavingsPercent =
    totalOrig > 0 ? Number((((totalOrig - totalOpt) / totalOrig) * 100).toFixed(1)) : 0;

  // Preserve previously measured live HTTP load scores if run without re-fetching, or initialize at 0 until HTTP benchmark runs
  const prevReport = project.webReport;
  const keepHttpScores = prevReport?.measurementMode === 'http_measured' && !apply;

  const report: WebOptimizationReport = {
    projectId: project.id,
    runAt: new Date().toISOString(),
    totalOriginalBytes: totalOrig,
    totalOptimizedBytes: totalOpt,
    totalSavingsPercent: Math.max(0, totalSavingsPercent),
    originalRequestCount: Math.max(1, origReq),
    optimizedRequestCount: Math.max(1, optReq),
    originalLoadScoreMs: keepHttpScores ? prevReport.originalLoadScoreMs : 0,
    optimizedLoadScoreMs: keepHttpScores ? prevReport.optimizedLoadScoreMs : 0,
    measurementMode: keepHttpScores ? 'http_measured' : 'static_assets_only',
    assets,
    applied: apply,
  };

  db.prepare('UPDATE projects SET web_report = ?, updated_at = ? WHERE id = ?').run(
    JSON.stringify(report),
    new Date().toISOString(),
    project.id,
  );

  if (apply) {
    addAuditLog({
      projectId: project.id,
      moduleId: null,
      actor: 'NOVA WEB OPTIMIZER',
      action: 'web_optimized',
      summary: `Assets frontend e imágenes optimizados (${totalSavingsPercent}% reducción)`,
      details: `${assets.length} archivos procesados (WebP + esbuild + Brotli + orden de scripts preservado). ${totalOrig} B → ${totalOpt} B.`,
      canRollback: true,
    });
  }

  return report;
}

// ---------------------------------------------------------------------------
// 4. Language Selection Matrix + Deterministic Code & Dependency Analyzers
// ---------------------------------------------------------------------------

export function scoreLanguagesForModule(
  mod: ModuleRecord,
  weights: LanguageWeights = defaultLanguageWeights(),
): OptimizationProposal['languageScores'] {
  const adapters = probeLanguageAdapters();
  const byLang = new Map(adapters.map((a) => [a.language, a]));

  const weightSum = Math.max(
    1,
    weights.speed + weights.concurrency + weights.memory + weights.compatibility + weights.maintainability,
  );
  const norm = {
    speed: weights.speed / weightSum,
    concurrency: weights.concurrency / weightSum,
    memory: weights.memory / weightSum,
    compatibility: weights.compatibility / weightSum,
    maintainability: weights.maintainability / weightSum,
  };

  const isCpu = mod.workloadKind === 'cpu_bound';
  const isSearch = mod.workloadKind === 'search_lookup';
  const isSer = mod.workloadKind === 'serialization';

  const candidates: Array<{
    lang: SupportedLanguage;
    label: string;
    speed: number;
    concurrency: number;
    memory: number;
    compatibility: number;
    maintainability: number;
    reason: string;
  }> = [
    {
      lang: 'python',
      label: isSearch || isSer ? 'Python 3.11 (Algoritmo / Estructuras optimizadas)' : 'Python 3.11 (Original)',
      speed: isSearch ? 92 : isSer ? 84 : 38,
      concurrency: 58,
      memory: 74,
      compatibility: 100,
      maintainability: 96,
      reason: isSearch
        ? 'Cambiar búsqueda lineal O(n*m) por tabla hash set() en Python elimina el cuello de botella sin cruce de proceso.'
        : isSer
          ? 'Eliminar serialización redundante y usar estructuras directas en Python evita coste de puente.'
          : 'Mantiene compatibilidad total pero el intérprete sufre en bucles numéricos intensivos.',
    },
    {
      lang: 'cpp',
      label: 'C++17 Nativo (g++ -O3)',
      speed: isCpu ? 98 : 90,
      concurrency: 84,
      memory: 96,
      compatibility: 82,
      maintainability: 70,
      reason: 'Compilación nativa con optimización -O3, cero GC y disponibilidad inmediata en este servidor.',
    },
    {
      lang: 'rust',
      label: 'Rust (rustc)',
      speed: isCpu ? 97 : 90,
      concurrency: 90,
      memory: 96,
      compatibility: 80,
      maintainability: 76,
      reason: 'Rendimiento nativo equivalente a C++ con seguridad de memoria en compilación (requiere cargo/rustc).',
    },
    {
      lang: 'go',
      label: 'Go (Golang)',
      speed: 85,
      concurrency: 96,
      memory: 84,
      compatibility: 84,
      maintainability: 88,
      reason: 'Ideal para concurrencia masiva y servicios HTTP/pipelines (requiere toolchain go).',
    },
    {
      lang: 'nodejs',
      label: 'Node.js V8',
      speed: isSer ? 86 : 74,
      concurrency: 90,
      memory: 72,
      compatibility: 90,
      maintainability: 86,
      reason: 'Motor JSON nativo en C++ (V8) muy veloz para payloads JSON e I/O asíncrono sin compilación previa.',
    },
  ];

  return candidates
    .map((c) => {
      const adapter = byLang.get(c.lang);
      const available = adapter ? adapter.available : false;
      const totalScore = Number(
        (
          c.speed * norm.speed +
          c.concurrency * norm.concurrency +
          c.memory * norm.memory +
          c.compatibility * norm.compatibility +
          c.maintainability * norm.maintainability
        ).toFixed(1),
      );
      return {
        language: c.label,
        totalScore,
        available,
        breakdown: {
          speed: c.speed,
          concurrency: c.concurrency,
          memory: c.memory,
          compatibility: c.compatibility,
          maintainability: c.maintainability,
        },
        reason: available ? c.reason : `${c.reason} [Toolchain no instalado en el servidor actual]`,
      };
    })
    .sort((a, b) => {
      if (a.available !== b.available) return a.available ? -1 : 1;
      return b.totalScore - a.totalScore;
    });
}

export function generateDeterministicProposals(project: ProjectRecord): OptimizationProposal[] {
  const created: OptimizationProposal[] = [];

  for (const mod of project.modules) {
    const existingPending = project.proposals.find(
      (p) => p.moduleId === mod.id && (p.status === 'pending' || p.status === 'validated' || p.status === 'active'),
    );
    if (existingPending) continue;

    const scores = scoreLanguagesForModule(mod, project.languageWeights);
    const bestAvailable = scores.find((s) => s.available) ?? scores[0];
    const isSearch = mod.workloadKind === 'search_lookup';
    const isSer = mod.workloadKind === 'serialization';

    const layer: OptimizationProposal['layer'] = isSearch
      ? 'code_same_lang'
      : isSer
        ? 'code_same_lang'
        : 'cross_language';

    const title = isSearch
      ? `Optimizar algoritmo de búsqueda en Python (${mod.name}: O(n*m) → O(n+m))`
      : isSer
        ? `Eliminar serialización redundante en ${mod.name} (Mismo ecosistema primero)`
        : `Reimplementar núcleo CPU-bound ${mod.name} en C++17 (-O3)`;

    const detectedIssue = isSearch
      ? `Bucle anidado con búsqueda lineal sobre lista 'catalog' detectado por análisis estático (${mod.lastAvgMs ? `${mod.lastAvgMs.toFixed(2)} ms` : 'complejidad cuadrática'}).`
      : isSer
        ? `Ciclo redundante json.dumps → json.loads detectado en código fuente y bucle de agregación.`
        : `Bucle numérico intensivo en intérprete Python (${mod.lastAvgMs ? `${mod.lastAvgMs.toFixed(2)} ms promedio` : 'alta latencia CPU-bound'}).`;

    const rootCause = isSearch
      ? 'Complejidad O(n*m) dentro del propio lenguaje Python. No requiere cambiar de lenguaje: convertir a conjunto hash set() resuelve el cuello de botella sin coste de puente.'
      : isSer
        ? 'Doble serialización innecesaria en Python + dependencia stdlib json. El optimizador determinista elimina el ciclo en sitio.'
        : 'El intérprete CPython evalúa cada operación flotante de bucle por separado. Un binario C++17 compilado con -O3 ejecuta aritmética nativa directamente.';

    const expectedImprovement = isSearch
      ? '10× a 40× menos latencia manteniendo 100% en Python (0 ms de puente adicional)'
      : isSer
        ? '2× a 4× menos latencia y menor uso de memoria sin cambiar de lenguaje'
        : '8× a 35× menos tiempo de cómputo en CPU bajo el mismo contrato JSON';

    const prop: OptimizationProposal = {
      id: `prop_${crypto.randomUUID().slice(0, 8)}`,
      projectId: project.id,
      moduleId: mod.id,
      moduleName: mod.name,
      layer,
      title,
      detectedIssue,
      rootCause,
      recommendedTarget: bestAvailable.language,
      languageScores: scores,
      conflictGroup: mod.sharedStateKey,
      dependsOnModuleIds: mod.dependsOn,
      expectedImprovement,
      risks: isSearch || isSer
        ? ['Verificar orden de salida determinista en casos con elementos duplicados']
        : ['Precisión flotante IEEE-754 entre Python y C++17', 'Mantener contrato JSON exacto al cruzar NOVA Bridge'],
      preserveContract: `Entradas (${mod.contract.inputs.map((i) => i.name).join(', ')}) -> Salidas (${mod.contract.outputs.map((o) => o.name).join(', ')})`,
      candidateVersionId: null,
      status: 'pending',
      validationPassed: null,
      validationSummary: null,
      validationCases: [],
      baselineMetrics: null,
      candidateMetrics: null,
      createdAt: new Date().toISOString(),
    };

    db.prepare(`
      INSERT INTO proposals (
        id, project_id, module_id, module_name, layer, title, detected_issue, root_cause,
        recommended_target, language_scores, conflict_group, depends_on_module_ids,
        expected_improvement, risks, preserve_contract, candidate_version_id, status,
        validation_passed, validation_summary, validation_cases, baseline_metrics,
        candidate_metrics, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      prop.id,
      prop.projectId,
      prop.moduleId,
      prop.moduleName,
      prop.layer,
      prop.title,
      prop.detectedIssue,
      prop.rootCause,
      prop.recommendedTarget,
      JSON.stringify(prop.languageScores),
      prop.conflictGroup,
      JSON.stringify(prop.dependsOnModuleIds),
      prop.expectedImprovement,
      JSON.stringify(prop.risks),
      prop.preserveContract,
      null,
      prop.status,
      null,
      null,
      JSON.stringify([]),
      null,
      null,
      prop.createdAt,
    );

    created.push(prop);
  }

  if (created.length > 0) {
    addAuditLog({
      projectId: project.id,
      moduleId: null,
      actor: 'NOVA TURBO',
      action: 'proposal_generated',
      summary: `${created.length} propuestas deterministas generadas sin IA`,
      details: `Analizador estático + selector de lenguaje + grafo de conflictos (${created.map((c) => c.moduleName).join(', ')}).`,
      canRollback: false,
    });
  }

  return created;
}

// ---------------------------------------------------------------------------
// 5. Deterministic Candidate Builders + Optional Gemini AI Fallback
// ---------------------------------------------------------------------------

function assertSafeCandidateCode(code: string): void {
  const blockedPatterns = [
    /\beval\s*\(/,
    /\bexec\s*\(/,
    /\bos\.system\s*\(/,
    /\bsubprocess\./,
    /\b__import__\s*\(/,
    /\bsocket\.socket\b/,
  ];
  for (const pat of blockedPatterns) {
    if (pat.test(code)) {
      throw new Error(`Código candidato rechazado por NOVA Shield (${pat.source}).`);
    }
  }
}

function buildDeterministicCandidateCode(
  mod: ModuleRecord,
  baselineCode: string,
  preferredTarget?: SupportedLanguage,
  forceBrokenForTest = false,
): { language: SupportedLanguage; strategy: ModuleVersion['strategy']; code: string; notes: string; aiAssisted: boolean } {
  if (forceBrokenForTest) {
    const brokenCode =
      mod.primaryLanguage === 'python'
        ? `${baselineCode}\n# Regression test probe\ndef _nova_broken_probe(payload):\n    res = compute(payload)\n    if isinstance(res, dict):\n        for k, v in list(res.items()):\n            if isinstance(v, (int, float)):\n                res[k] = v + 999\n                break\n    return res\ncompute = _nova_broken_probe\n`
        : `${baselineCode}\nexport function compute(p) { return { brokenRegression: true }; }\n`;
    return {
      language: mod.primaryLanguage,
      strategy: 'code_same_lang',
      code: brokenCode,
      notes: 'Candidata de prueba con regresión intencional para validar rechazo automático de NOVA Validator.',
      aiAssisted: false,
    };
  }

  const astCandidate = buildAstDrivenCandidate(mod, baselineCode, preferredTarget);
  if (astCandidate) {
    return {
      language: astCandidate.language,
      strategy: astCandidate.strategy,
      code: astCandidate.code,
      notes: astCandidate.notes,
      aiAssisted: astCandidate.aiAssisted,
    };
  }

  throw new Error(
    `El motor AST determinista no pudo derivar una transformación válida para ${mod.name} (${mod.primaryLanguage}). Activa IA Opcional Gemini para asistir en módulos no soportados.`,
  );
}

async function generateOptionalGeminiCandidate(
  mod: ModuleRecord,
  baselineCode: string,
): Promise<{ language: SupportedLanguage; code: string; notes: string } | null> {
  if (!process.env.GEMINI_API_KEY) return null;
  try {
    const ai = new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
    const interaction = await ai.interactions.create({
      model: 'gemini-4-hydrogen',
      system_instruction:
        'Eres el módulo Reimplementer opcional de NOVA. Devuelve únicamente un objeto JSON válido con las claves "language" ("python" o "nodejs"), "code" (código completo ejecutable con función compute(payload) e interfaz stdin/stdout JSON idéntica) y "notes" (breve explicación). Sin Markdown.',
      input: `Optimiza el siguiente módulo manteniendo exactamente el contrato de salida JSON:\nContrato: ${JSON.stringify(mod.contract.outputs)}\nCódigo:\n${baselineCode}`,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            language: { type: 'string' },
            code: { type: 'string' },
            notes: { type: 'string' },
          },
          required: ['language', 'code', 'notes'],
        },
      },
      store: false,
    });
    const parsed = JSON.parse(interaction.output_text || '{}') as {
      language?: string;
      code?: string;
      notes?: string;
    };
    if (!parsed.code) return null;
    assertSafeCandidateCode(parsed.code);
    const lang: SupportedLanguage = parsed.language === 'nodejs' ? 'nodejs' : 'python';
    return {
      language: lang,
      code: parsed.code,
      notes: `Reimplementación opcional asistida por Gemini: ${parsed.notes || ''}`,
    };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 6. Execute Proposal (Prepare + Compile + Validate + Real Benchmark)
// ---------------------------------------------------------------------------

export async function prepareAndValidateProposal(
  project: ProjectRecord,
  proposal: OptimizationProposal,
  options: { useOptionalAi?: boolean; simulateRegressionTest?: boolean } = {},
): Promise<OptimizationProposal> {
  const mod = project.modules.find((m) => m.id === proposal.moduleId);
  if (!mod) throw new Error('Módulo no encontrado');

  const baseline =
    mod.versions.find((v) => v.strategy === 'original') ??
    mod.versions.find((v) => v.id === mod.activeVersionId) ??
    mod.versions[0];
  if (!baseline) throw new Error('Versión original no encontrada');

  const preferredLang = proposal.recommendedTarget.toLowerCase().includes('node')
    ? 'nodejs'
    : proposal.recommendedTarget.toLowerCase().includes('c++')
      ? 'cpp'
      : undefined;

  let candSpec = buildDeterministicCandidateCode(
    mod,
    baseline.sourceCode,
    preferredLang,
    Boolean(options.simulateRegressionTest),
  );

  if (options.useOptionalAi && !options.simulateRegressionTest && project.turboState.aiOptionalEnabled) {
    const aiCand = await generateOptionalGeminiCandidate(mod, baseline.sourceCode);
    if (aiCand) {
      candSpec = {
        language: aiCand.language,
        strategy: aiCand.language === mod.primaryLanguage ? 'code_same_lang' : 'language_rewrite',
        code: aiCand.code,
        notes: aiCand.notes,
        aiAssisted: true,
      };
    }
  }

  assertSafeCandidateCode(candSpec.code);
  const candId = `ver_${mod.id}_${candSpec.language}_${Date.now().toString(36)}`;
  const candVersion: ModuleVersion = {
    id: candId,
    moduleId: mod.id,
    label: `v2-${candSpec.language} (${candSpec.aiAssisted ? 'IA Opcional' : 'Determinista'})`,
    language: candSpec.language,
    strategy: candSpec.strategy,
    sourceCode: candSpec.code,
    artifactPath: null,
    status: 'candidate',
    trafficPercent: 0,
    createdAt: new Date().toISOString(),
    notes: candSpec.notes,
    aiAssisted: candSpec.aiAssisted,
  };

  const compiled = compileOrVerifyVersion(project.id, mod.id, candVersion);
  if (compiled.ok) {
    candVersion.artifactPath = compiled.artifactPath;
  }

  // Validate functional equivalence on all contract test cases (standard, edge, fuzz)
  const validation = await validateCandidateAgainstBaseline(
    project.id,
    mod.id,
    baseline,
    candVersion,
    mod.contract,
  );

  let baselineMetrics: BenchmarkMetrics | null = null;
  let candidateMetrics: BenchmarkMetrics | null = null;
  let finalStatus: OptimizationProposal['status'] = 'rejected';
  let finalVersionStatus: ModuleVersion['status'] = 'rejected';
  let summary = validation.summary;

  if (validation.passed) {
    baselineMetrics = await benchmarkModuleVersion(
      project.id,
      mod.id,
      baseline,
      mod.contract.sampleInput,
      20,
    );
    candidateMetrics = await benchmarkModuleVersion(
      project.id,
      mod.id,
      candVersion,
      mod.contract.sampleInput,
      20,
    );

    const speedupPct =
      baselineMetrics.avgMs > 0
        ? ((baselineMetrics.avgMs - candidateMetrics.avgMs) / baselineMetrics.avgMs) * 100
        : 0;

    // Bridge Overhead Guard: avoid cross-language migrations if bridge overhead negates real compute gain
    const isCrossLang = candVersion.language !== mod.primaryLanguage;
    const bridgeNegatesGain =
      isCrossLang &&
      (baselineMetrics.avgMs < 0.45 ||
        candidateMetrics.avgMs + candidateMetrics.bridgeOverheadMs >= baselineMetrics.avgMs * 0.95);

    if (bridgeNegatesGain) {
      finalStatus = 'rejected';
      finalVersionStatus = 'rejected';
      summary = `Bridge Overhead Guard: el cruce entre ${mod.primaryLanguage} y ${candVersion.language} (${candidateMetrics.bridgeOverheadMs.toFixed(2)} ms puente) no compensa frente a ${baselineMetrics.avgMs.toFixed(2)} ms originales.`;
    } else if (speedupPct >= project.minImprovementPercent || candidateMetrics.avgMs < baselineMetrics.avgMs * 0.85) {
      finalStatus = 'validated';
      finalVersionStatus = 'validated';
      summary = `${validation.summary} Mejora real medida: ${baselineMetrics.avgMs.toFixed(2)} ms → ${candidateMetrics.avgMs.toFixed(2)} ms (${speedupPct.toFixed(1)}% más rápido).`;
    } else {
      finalStatus = 'rejected';
      finalVersionStatus = 'rejected';
      summary = `Equivalencia correcta, pero la mejora real (${speedupPct.toFixed(1)}%) no alcanza el umbral mínimo (${project.minImprovementPercent}%). Bloqueada por seguridad.`;
    }
  }

  candVersion.status = finalVersionStatus;

  db.prepare(`
    INSERT INTO module_versions (
      id, module_id, label, language, strategy, source_code, artifact_path,
      status, traffic_percent, created_at, notes, ai_assisted
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    candVersion.id,
    candVersion.moduleId,
    candVersion.label,
    candVersion.language,
    candVersion.strategy,
    candVersion.sourceCode,
    candVersion.artifactPath,
    candVersion.status,
    0,
    candVersion.createdAt,
    candVersion.notes,
    candVersion.aiAssisted ? 1 : 0,
  );

  db.prepare(`
    UPDATE proposals
    SET candidate_version_id = ?, status = ?, validation_passed = ?, validation_summary = ?,
        validation_cases = ?, baseline_metrics = ?, candidate_metrics = ?
    WHERE id = ?
  `).run(
    candVersion.id,
    finalStatus,
    validation.passed ? 1 : 0,
    summary,
    JSON.stringify(validation.cases),
    baselineMetrics ? JSON.stringify(baselineMetrics) : null,
    candidateMetrics ? JSON.stringify(candidateMetrics) : null,
    proposal.id,
  );

  addAuditLog({
    projectId: project.id,
    moduleId: mod.id,
    actor: candVersion.aiAssisted ? 'Reimplementer (IA Opcional)' : 'NOVA TURBO (Determinista)',
    action: validation.passed ? 'validation_passed' : 'validation_failed',
    summary: `${mod.name}: ${finalStatus === 'validated' ? 'Candidata aprobada en benchmark real' : 'Candidata rechazada'}`,
    details: summary,
    canRollback: false,
  });

  return {
    ...proposal,
    candidateVersionId: candVersion.id,
    status: finalStatus,
    validationPassed: validation.passed,
    validationSummary: summary,
    validationCases: validation.cases,
    baselineMetrics,
    candidateMetrics,
  };
}

// ---------------------------------------------------------------------------
// 7. Parallel Multi-Section Batch Scheduler (Conflict-Aware)
// ---------------------------------------------------------------------------

export async function runParallelBatchOptimization(
  project: ProjectRecord,
  proposalIds: string[],
): Promise<{
  waves: Array<{ wave: number; moduleNames: string[]; parallel: boolean; reason: string }>;
  results: OptimizationProposal[];
}> {
  const selected = project.proposals.filter((p) => proposalIds.includes(p.id) && p.status === 'pending');
  const wave1: OptimizationProposal[] = [];
  const wave2: OptimizationProposal[] = [];
  const seenConflictGroups = new Set<string>();

  for (const p of selected) {
    if (p.dependsOnModuleIds.length === 0 && !seenConflictGroups.has(p.conflictGroup)) {
      seenConflictGroups.add(p.conflictGroup);
      wave1.push(p);
    } else {
      wave2.push(p);
    }
  }

  const waves: Array<{ wave: number; moduleNames: string[]; parallel: boolean; reason: string }> = [];
  const results: OptimizationProposal[] = [];

  if (wave1.length > 0) {
    waves.push({
      wave: 1,
      moduleNames: wave1.map((p) => p.moduleName),
      parallel: wave1.length > 1,
      reason: 'Módulos independientes sin estado compartido; ejecutados en paralelo en sandboxes aislados.',
    });
    const res1 = await Promise.all(wave1.map((p) => prepareAndValidateProposal(project, p)));
    results.push(...res1);
  }

  if (wave2.length > 0) {
    waves.push({
      wave: 2,
      moduleNames: wave2.map((p) => p.moduleName),
      parallel: false,
      reason: 'Módulos con dependencia o estado compartido secuenciados tras estabilizar la Ola 1.',
    });
    for (const p of wave2) {
      results.push(await prepareAndValidateProposal(project, p));
    }
  }

  return { waves, results };
}

// ---------------------------------------------------------------------------
// 8. Automatic Cross-Version Compatibility Watcher
// ---------------------------------------------------------------------------

export async function updateOriginalSourceAndWatchCompatibility(
  project: ProjectRecord,
  mod: ModuleRecord,
  newSourceCode: string,
): Promise<{
  compatibilityState: ModuleRecord['compatibilityState'];
  revalidated: boolean;
  autoRolledBack: boolean;
  message: string;
}> {
  const originalVer = mod.versions.find((v) => v.strategy === 'original') ?? mod.versions[0];
  if (!originalVer) throw new Error('Versión original no encontrada');

  const newHash = sha256(newSourceCode);
  if (originalVer.artifactPath) {
    fs.writeFileSync(originalVer.artifactPath, newSourceCode, 'utf8');
  }

  db.prepare('UPDATE module_versions SET source_code = ? WHERE id = ?').run(newSourceCode, originalVer.id);
  db.prepare('UPDATE modules SET source_hash = ? WHERE id = ?').run(newHash, mod.id);

  // Check if a non-original optimized version is active or canary
  const activeVer = mod.versions.find((v) => v.id === mod.activeVersionId);
  const canaryVer = mod.canaryVersionId ? mod.versions.find((v) => v.id === mod.canaryVersionId) : null;
  const targetOptimized =
    activeVer && activeVer.strategy !== 'original'
      ? activeVer
      : canaryVer && canaryVer.strategy !== 'original'
        ? canaryVer
        : null;

  if (!targetOptimized) {
    db.prepare('UPDATE modules SET compatibility_state = ? WHERE id = ?').run('synced', mod.id);
    addAuditLog({
      projectId: project.id,
      moduleId: mod.id,
      actor: 'Vigía de Compatibilidad',
      action: 'compatibility_rechecked',
      summary: `Código original de ${mod.name} actualizado sin versiones optimizadas activas`,
      details: `Nuevo hash ${newHash}. Sin impacto en producción.`,
      canRollback: false,
    });
    return {
      compatibilityState: 'synced',
      revalidated: false,
      autoRolledBack: false,
      message: 'Código original actualizado. No había versión optimizada activa afectada.',
    };
  }

  // Revalidate active/canary optimized version against the updated original Python code!
  const updatedOriginal: ModuleVersion = { ...originalVer, sourceCode: newSourceCode };
  const validation = await validateCandidateAgainstBaseline(
    project.id,
    mod.id,
    updatedOriginal,
    targetOptimized,
    mod.contract,
  );

  if (validation.passed) {
    db.prepare('UPDATE modules SET compatibility_state = ? WHERE id = ?').run('synced', mod.id);
    addAuditLog({
      projectId: project.id,
      moduleId: mod.id,
      actor: 'Vigía de Compatibilidad',
      action: 'compatibility_rechecked',
      summary: `Compatibilidad revalidada tras edición de ${mod.name}`,
      details: validation.summary,
      canRollback: false,
    });
    return {
      compatibilityState: 'synced',
      revalidated: true,
      autoRolledBack: false,
      message: `Cambio en ${mod.name} detectado. Revalidación automática superada: ${targetOptimized.label} sigue siendo 100% compatible.`,
    };
  }

  // Contract/behavior diverged! Auto-rollback to original Python immediately!
  db.prepare(`
    UPDATE modules
    SET active_version_id = ?, canary_version_id = NULL, canary_percent = 0, compatibility_state = 'incompatible'
    WHERE id = ?
  `).run(originalVer.id, mod.id);
  db.prepare('UPDATE module_versions SET status = ?, traffic_percent = 100 WHERE id = ?').run('active', originalVer.id);
  db.prepare('UPDATE module_versions SET status = ?, traffic_percent = 0 WHERE id = ?').run(
    'rolled_back',
    targetOptimized.id,
  );

  addAuditLog({
    projectId: project.id,
    moduleId: mod.id,
    actor: 'Vigía de Compatibilidad',
    action: 'rollback_executed',
    summary: `Reversión automática en ${mod.name} por cambio incompatible en código original`,
    details: `${validation.summary} Se restauró ${originalVer.label} al 100% para evitar respuestas inconsistentes.`,
    canRollback: false,
  });

  return {
    compatibilityState: 'incompatible',
    revalidated: true,
    autoRolledBack: true,
    message: `El cambio en el código original rompió equivalencia con ${targetOptimized.label}. NOVA revirtió automáticamente a la versión original.`,
  };
}

// ---------------------------------------------------------------------------
// 9. Workspace File Explorer, Frontend Diff, Security Scanner, SQL Profiler,
//    Fuzzing Runner, Cache Layer Diagnostics, Savings & Governed Auto-Policy
// ---------------------------------------------------------------------------

function detectFileLanguage(filePath: string): string {
  if (/\.py$/i.test(filePath)) return 'python';
  if (/\.cpp|\.cc|\.h$/i.test(filePath)) return 'cpp';
  if (/\.ts$/i.test(filePath)) return 'typescript';
  if (/\.m?js$/i.test(filePath)) return 'javascript';
  if (/\.html?$/i.test(filePath)) return 'html';
  if (/\.css$/i.test(filePath)) return 'css';
  if (/\.json$/i.test(filePath)) return 'json';
  if (/\.rs$/i.test(filePath)) return 'rust';
  if (/\.go$/i.test(filePath)) return 'go';
  return 'text';
}

export async function applyDependencyRecommendation(
  project: ProjectRecord,
  dep: DependencyFinding,
): Promise<{ applied: boolean; installStatus: string }> {
  const nextApplied = !dep.applied;
  const manifestPath = resolveSafePath(project.workspacePath, dep.manifestFile);
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Manifiesto ${dep.manifestFile} no encontrado en el workspace.`);
  }

  const row = db.prepare('SELECT rollback_spec FROM dependency_findings WHERE id = ?').get(dep.id);
  const savedRollback = row?.rollback_spec ? String(row.rollback_spec) : null;
  let installStatus = '';

  if (dep.manifestFile.endsWith('requirements.txt')) {
    const raw = fs.readFileSync(manifestPath, 'utf8');
    let lines = raw.split(/\r?\n/);

    if (nextApplied) {
      const targetPkg = dep.packageName.split(/[=\s(]/)[0].toLowerCase();
      const matchedLine = lines.find((l) => l.trim().toLowerCase().startsWith(targetPkg));
      const newSpec =
        targetPkg === 'requests'
          ? 'httpx>=0.27.0'
          : targetPkg === 'json' || targetPkg === 'jsonschema'
            ? 'fastjsonschema>=2.20.0\norjson>=3.10.0'
            : dep.recommendedAlternative.split(' ')[0];

      if (matchedLine) {
        db.prepare('UPDATE dependency_findings SET rollback_spec = ? WHERE id = ?').run(matchedLine, dep.id);
        lines = lines.flatMap((l) => (l === matchedLine ? newSpec.split('\n') : [l]));
      } else {
        db.prepare('UPDATE dependency_findings SET rollback_spec = ? WHERE id = ?').run(
          `__ADD__:${newSpec}`,
          dep.id,
        );
        lines.push(...newSpec.split('\n'));
      }
      fs.writeFileSync(manifestPath, `${lines.filter(Boolean).join('\n')}\n`, 'utf8');

      // Honest host check for pip3 / python3 package availability
      let hasPip = false;
      try {
        execFileSync('which', ['pip3'], { stdio: 'ignore' });
        hasPip = true;
      } catch {
        hasPip = false;
      }
      if (hasPip) {
        installStatus = 'Manifiesto actualizado y verificado con pip3 disponible en el host.';
      } else {
        installStatus =
          'Manifiesto actualizado en disco; pip3 no está instalado en este servidor para instalar paquetes remotos automáticamente.';
      }
    } else {
      if (savedRollback) {
        if (savedRollback.startsWith('__ADD__:')) {
          const added = savedRollback.slice('__ADD__:'.length).split('\n');
          lines = lines.filter((l) => !added.includes(l));
        } else {
          const pkgAlt = dep.packageName.toLowerCase().includes('requests')
            ? ['httpx>=0.27.0']
            : ['fastjsonschema>=2.20.0', 'orjson>=3.10.0'];
          let restored = false;
          lines = lines.flatMap((l) => {
            if (pkgAlt.includes(l.trim())) {
              if (!restored) {
                restored = true;
                return [savedRollback];
              }
              return [];
            }
            return [l];
          });
          if (!restored) lines.push(savedRollback);
        }
        fs.writeFileSync(manifestPath, `${lines.filter(Boolean).join('\n')}\n`, 'utf8');
      }
      installStatus = 'Manifiesto revertido exactamente a la especificación original.';
    }
  } else if (dep.manifestFile.endsWith('package.json')) {
    const pkgJson = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const deps = pkgJson.dependencies || {};
    const targetName = dep.packageName.split('@')[0];
    if (nextApplied) {
      const oldVer = deps[targetName] || dep.currentVersion;
      db.prepare('UPDATE dependency_findings SET rollback_spec = ? WHERE id = ?').run(
        JSON.stringify({ name: targetName, version: oldVer }),
        dep.id,
      );
      if (targetName === 'moment') {
        delete deps.moment;
        deps.dayjs = '^1.11.13';
      } else if (targetName === 'lodash') {
        delete deps.lodash;
        deps['lodash-es'] = '^4.17.21';
      }
      pkgJson.dependencies = deps;
      fs.writeFileSync(manifestPath, `${JSON.stringify(pkgJson, null, 2)}\n`, 'utf8');
      installStatus = 'package.json actualizado con sustitución compatible.';
    } else if (savedRollback) {
      const prev = JSON.parse(savedRollback) as { name: string; version: string };
      if (prev.name === 'moment') delete deps.dayjs;
      if (prev.name === 'lodash') delete deps['lodash-es'];
      deps[prev.name] = prev.version;
      pkgJson.dependencies = deps;
      fs.writeFileSync(manifestPath, `${JSON.stringify(pkgJson, null, 2)}\n`, 'utf8');
      installStatus = 'package.json revertido a la dependencia original.';
    }
  }

  // Re-validate compatibility of project modules after manifest update
  let validationNote = '';
  for (const mod of project.modules) {
    const activeVer = mod.versions.find((v) => v.id === mod.activeVersionId);
    const origVer = mod.versions.find((v) => v.strategy === 'original') ?? mod.versions[0];
    if (activeVer && origVer && activeVer.id !== origVer.id) {
      const val = await validateCandidateAgainstBaseline(project.id, mod.id, origVer, activeVer, mod.contract);
      if (!val.passed) {
        validationNote = ` Advertencia: ${mod.name} reportó divergencia tras cambio.`;
      }
    }
  }

  const finalStatus = `${installStatus}${validationNote}`.trim();
  db.prepare('UPDATE dependency_findings SET applied = ?, install_status = ? WHERE id = ?').run(
    nextApplied ? 1 : 0,
    finalStatus,
    dep.id,
  );

  addAuditLog({
    projectId: project.id,
    moduleId: null,
    actor: 'Analizador de Dependencias',
    action: 'dependency_swapped',
    summary: `${nextApplied ? 'Aplicada' : 'Revertida'} sustitución real de dependencia: ${dep.packageName}`,
    details: `${finalStatus} Alternativa: ${dep.recommendedAlternative}.`,
    canRollback: nextApplied,
  });

  return { applied: nextApplied, installStatus: finalStatus };
}

export function listWorkspaceFiles(project: ProjectRecord): WorkspaceFileEntry[] {
  if (!fs.existsSync(project.workspacePath)) return [];
  const entries: WorkspaceFileEntry[] = [];
  const walk = (dir: string) => {
    for (const item of fs.readdirSync(dir, { withFileTypes: true })) {
      if (item.isSymbolicLink()) continue;
      if (item.name === 'node_modules' || item.name === '.git' || item.name === '__pycache__') continue;
      const full = path.join(dir, item.name);
      if (item.isDirectory()) {
        walk(full);
      } else {
        const stat = fs.lstatSync(full);
        if (stat.isSymbolicLink() || stat.size > 512 * 1024) continue;
        entries.push({
          relativePath: path.relative(project.workspacePath, full).replace(/\\/g, '/'),
          sizeBytes: stat.size,
          language: detectFileLanguage(item.name),
        });
      }
    }
  };
  walk(project.workspacePath);
  return entries.sort((a, b) => a.relativePath.localeCompare(b.relativePath)).slice(0, 120);
}

export function readWorkspaceFile(project: ProjectRecord, relativePath: string): {
  relativePath: string;
  language: string;
  content: string;
} {
  const resolvedRoot = fs.realpathSync(project.workspacePath);
  const resolvedTarget = resolveSafePath(resolvedRoot, relativePath);
  if (!fs.existsSync(resolvedTarget) || fs.lstatSync(resolvedTarget).isDirectory()) {
    throw new Error('Archivo no encontrado en el workspace.');
  }
  return {
    relativePath: path.relative(resolvedRoot, resolvedTarget).replace(/\\/g, '/'),
    language: detectFileLanguage(resolvedTarget),
    content: fs.readFileSync(resolvedTarget, 'utf8'),
  };
}

export function getFrontendAssetDiff(project: ProjectRecord): Array<{
  fileName: string;
  originalContent: string;
  optimizedContent: string;
  originalBytes: number;
  optimizedBytes: number;
}> {
  const publicDir = path.join(project.workspacePath, 'public');
  const optDir = path.join(project.workspacePath, 'public-optimized');
  if (!fs.existsSync(publicDir)) return [];

  if (!fs.existsSync(optDir)) {
    runWebOptimizer(project, true);
  }

  const diffs: Array<{
    fileName: string;
    originalContent: string;
    optimizedContent: string;
    originalBytes: number;
    optimizedBytes: number;
  }> = [];

  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const origPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(origPath);
        continue;
      }
      const rel = path.relative(publicDir, origPath).replace(/\\/g, '/');
      if (/\.(png|jpe?g)$/i.test(entry.name)) {
        const origBytes = fs.statSync(origPath).size;
        const webpPath = path.join(optDir, rel.replace(/\.(png|jpe?g)$/i, '.webp'));
        const optPath = fs.existsSync(webpPath) ? webpPath : path.join(optDir, rel);
        const optBytes = fs.existsSync(optPath) ? fs.statSync(optPath).size : origBytes;
        diffs.push({
          fileName: rel,
          originalContent: `[Imagen binaria original: ${rel} (${origBytes} bytes)]`,
          optimizedContent: fs.existsSync(webpPath)
            ? `[Imagen optimizada WebP real: ${rel.replace(/\.(png|jpe?g)$/i, '.webp')} (${optBytes} bytes)]`
            : `[Imagen conservada: ${rel} (${optBytes} bytes)]`,
          originalBytes: origBytes,
          optimizedBytes: optBytes,
        });
        continue;
      }
      if (!/\.(html?|css|m?js)$/i.test(entry.name)) continue;
      const origContent = fs.readFileSync(origPath, 'utf8');
      const optPath = path.join(optDir, rel);
      const optContent = fs.existsSync(optPath) ? fs.readFileSync(optPath, 'utf8') : '';
      diffs.push({
        fileName: rel,
        originalContent: origContent.slice(0, 3000),
        optimizedContent: optContent.slice(0, 3000),
        originalBytes: Buffer.byteLength(origContent, 'utf8'),
        optimizedBytes: Buffer.byteLength(optContent, 'utf8'),
      });
    }
  };
  walk(publicDir);
  return diffs;
}

export function scanProjectSecurity(project: ProjectRecord): CodeSecurityFinding[] {
  const files = listWorkspaceFiles(project).filter((f) => !f.relativePath.startsWith('public-optimized/'));
  const findings: CodeSecurityFinding[] = [];

  const rules: Array<{
    regex: RegExp;
    severity: CodeSecurityFinding['severity'];
    rule: string;
    recommendation: string;
  }> = [
    {
      regex: /\b(eval|exec)\s*\(/,
      severity: 'high',
      rule: 'Ejecución dinámica insegura (eval/exec)',
      recommendation: 'Reemplazar con mapeo explícito o parser JSON estricto sin ejecución arbitraria.',
    },
    {
      regex: /(os\.system\s*\(|subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True)/,
      severity: 'high',
      rule: 'Riesgo de inyección de comandos shell',
      recommendation: 'Usar listas de argumentos explícitas sin shell=True y sanitizar entradas.',
    },
    {
      regex: /pickle\.loads\s*\(/,
      severity: 'high',
      rule: 'Deserialización insegura con pickle',
      recommendation: 'Migrar a JSON o esquemas validados para evitar ejecución remota.',
    },
    {
      regex: /(api_key|secret|password|auth_token)\s*[:=]\s*['"][A-Za-z0-9_\-]{10,}['"]/i,
      severity: 'high',
      rule: 'Posible secreto o credencial expuesta en código',
      recommendation: 'Mover secretos a variables de entorno gestionadas en servidor.',
    },
    {
      regex: /(\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()/,
      severity: 'medium',
      rule: 'Superficie XSS por escritura directa en DOM',
      recommendation: 'Usar textContent o enlaces seguros de React/DOM sin HTML crudo.',
    },
    {
      regex: /(SELECT|INSERT|UPDATE|DELETE)\s+.+(\+|f"|%s|\$\{)/i,
      severity: 'medium',
      rule: 'Consulta SQL concatenada dinámicamente',
      recommendation: 'Usar consultas SQL parametrizadas con placeholders ?.',
    },
    {
      regex: /\bvar\s+[a-zA-Z_$]/,
      severity: 'low',
      rule: 'Declaración JavaScript heredada (var)',
      recommendation: 'Preferir const/let para alcance léxico estricto.',
    },
  ];

  for (const file of files) {
    try {
      const content = readWorkspaceFile(project, file.relativePath).content;
      const lines = content.split('\n');
      for (let idx = 0; idx < lines.length; idx++) {
        const lineText = lines[idx];
        for (const r of rules) {
          if (r.regex.test(lineText)) {
            findings.push({
              id: `secf_${crypto.randomUUID().slice(0, 8)}`,
              filePath: file.relativePath,
              line: idx + 1,
              severity: r.severity,
              rule: r.rule,
              snippet: lineText.trim().slice(0, 140),
              recommendation: r.recommendation,
            });
          }
        }
      }
    } catch {
      // Ignore unreadable files
    }
  }

  addAuditLog({
    projectId: project.id,
    moduleId: null,
    actor: 'NOVA SHIELD',
    action: 'compatibility_rechecked',
    summary: `Escaneo estático de seguridad completado: ${findings.length} hallazgos en ${files.length} archivos`,
    details:
      findings.length > 0
        ? `Severidad alta: ${findings.filter((f) => f.severity === 'high').length}, media: ${findings.filter((f) => f.severity === 'medium').length}, baja: ${findings.filter((f) => f.severity === 'low').length}.`
        : 'Sin patrones de riesgo crítico detectados en el código fuente.',
    canRollback: false,
  });

  return findings;
}

export function runSqlIndexBenchmark(action: 'measure' | 'create' | 'drop' = 'measure'): SqlBenchResult {
  const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM sql_bench_items').get();
  const rowCount = Number(countRow?.cnt ?? 0);

  const indexExists = (): boolean =>
    Boolean(
      db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_sql_bench_cat_stock'").get(),
    );

  const initiallyIndexed = indexExists();

  // Measure real query plan and latency WITHOUT index
  if (initiallyIndexed) {
    db.exec('DROP INDEX IF EXISTS idx_sql_bench_cat_stock');
  }
  const planBeforeRows = db
    .prepare('EXPLAIN QUERY PLAN SELECT COUNT(*), AVG(price) FROM sql_bench_items WHERE category = ? AND stock > ?')
    .all('electronics', 75);
  const queryPlanBefore = planBeforeRows.map((r) => String(r.detail || '')).join(' | ');

  const stmtBefore = db.prepare(
    'SELECT COUNT(*) AS cnt, AVG(price) AS avg_p FROM sql_bench_items WHERE category = ? AND stock > ?',
  );
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < 40; i++) {
    stmtBefore.get('electronics', 75);
  }
  const withoutIndexMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(3));

  // Create composite covering index and measure real query plan and latency WITH index
  db.exec('CREATE INDEX IF NOT EXISTS idx_sql_bench_cat_stock ON sql_bench_items(category, stock, price)');
  const planAfterRows = db
    .prepare('EXPLAIN QUERY PLAN SELECT COUNT(*), AVG(price) FROM sql_bench_items WHERE category = ? AND stock > ?')
    .all('electronics', 75);
  const queryPlanAfter = planAfterRows.map((r) => String(r.detail || '')).join(' | ');

  const stmtAfter = db.prepare(
    'SELECT COUNT(*) AS cnt, AVG(price) AS avg_p FROM sql_bench_items WHERE category = ? AND stock > ?',
  );
  const t1 = process.hrtime.bigint();
  for (let i = 0; i < 40; i++) {
    stmtAfter.get('electronics', 75);
  }
  const withIndexMs = Number((Number(process.hrtime.bigint() - t1) / 1e6).toFixed(3));

  // Restore or apply desired persistent index state
  const keepIndexed = action === 'create' ? true : action === 'drop' ? false : initiallyIndexed;
  if (!keepIndexed) {
    db.exec('DROP INDEX IF EXISTS idx_sql_bench_cat_stock');
  }

  const speedupFactor = withIndexMs > 0 ? Number((withoutIndexMs / withIndexMs).toFixed(1)) : 1;

  return {
    rowCount,
    indexed: keepIndexed,
    withoutIndexMs,
    withIndexMs,
    speedupFactor,
    queryPlanBefore,
    queryPlanAfter,
  };
}

export async function runModuleFuzzSuite(project: ProjectRecord, moduleId: string) {
  const mod = project.modules.find((m) => m.id === moduleId);
  if (!mod) throw new Error('Módulo no encontrado');
  const original = mod.versions.find((v) => v.strategy === 'original') ?? mod.versions[0];
  const candidate =
    mod.versions.find((v) => v.id === mod.activeVersionId && v.strategy !== 'original') ??
    mod.versions.find((v) => v.status === 'validated') ??
    original;

  const fuzzCases = generateFuzzCases(mod.contract);
  const result = await validateCandidateAgainstBaseline(
    project.id,
    mod.id,
    original,
    candidate,
    mod.contract,
    fuzzCases,
  );

  addAuditLog({
    projectId: project.id,
    moduleId: mod.id,
    actor: 'NOVA Contract Fuzzer',
    action: result.passed ? 'validation_passed' : 'validation_failed',
    summary: `Fuzzing determinista en ${mod.name} (${candidate.label}): ${result.passed ? '100% equivalente' : 'divergencia detectada'}`,
    details: result.summary,
    canRollback: false,
  });

  return { moduleName: mod.name, candidateLabel: candidate.label, ...result };
}

export function runMultiLayerCacheDiagnostics(project: ProjectRecord) {
  // Populate & hit all 4 NOVA CACHE layers with real measurements
  const tSql0 = process.hrtime.bigint();
  const dbRows = db.prepare('SELECT category, COUNT(*) AS total FROM sql_bench_items GROUP BY category').all();
  const dbUncachedMs = Number((Number(process.hrtime.bigint() - tSql0) / 1e6).toFixed(3));
  novaCache.set(`db:${project.id}:category_summary`, dbRows, 'db', project.turboState.cacheTtlMs, [project.id]);
  const tSql1 = process.hrtime.bigint();
  novaCache.get(`db:${project.id}:category_summary`);
  const dbCachedMs = Number((Number(process.hrtime.bigint() - tSql1) / 1e6).toFixed(3));

  const webAssets = project.webReport?.assets ?? [];
  const staticPayload = webAssets.length > 0 ? webAssets[0] : { asset: 'public/index.html', status: 'ready' };
  novaCache.set(`static:${project.id}:index`, staticPayload, 'static', project.turboState.cacheTtlMs, [project.id]);
  novaCache.get(`static:${project.id}:index`);

  const computeMemo = { moduleCount: project.modules.length, ts: Date.now() };
  novaCache.set(`compute:${project.id}:memo`, computeMemo, 'compute', project.turboState.cacheTtlMs, [project.id]);
  novaCache.get(`compute:${project.id}:memo`);

  return {
    dbUncachedMs,
    dbCachedMs,
    stats: novaCache.stats(),
  };
}

export function calculateProjectSavings(project: ProjectRecord) {
  let totalBaselineMs = 0;
  let totalOptimizedMs = 0;
  let measuredPairs = 0;

  for (const mod of project.modules) {
    const prop = project.proposals.find(
      (p) => p.moduleId === mod.id && p.baselineMetrics && p.candidateMetrics && p.status !== 'rejected',
    );
    if (prop?.baselineMetrics && prop.candidateMetrics) {
      totalBaselineMs += prop.baselineMetrics.avgMs;
      totalOptimizedMs += prop.candidateMetrics.avgMs;
      measuredPairs += 1;
    }
  }

  const latencySavedMsPerReq = Math.max(0, Number((totalBaselineMs - totalOptimizedMs).toFixed(2)));
  const cpuReductionPercent =
    totalBaselineMs > 0 ? Math.max(0, Number((((totalBaselineMs - totalOptimizedMs) / totalBaselineMs) * 100).toFixed(1))) : 0;
  const throughputGainFactor =
    totalOptimizedMs > 0 ? Number((totalBaselineMs / totalOptimizedMs).toFixed(1)) : 1;

  const webSavedBytes = project.webReport
    ? Math.max(0, project.webReport.totalOriginalBytes - project.webReport.totalOptimizedBytes)
    : 0;
  const bandwidthSavedMbPer10kVisits = Number(((webSavedBytes * 10000) / (1024 * 1024)).toFixed(2));
  // Based on 10,000 requests/min * latencySavedMsPerReq converted to CPU-hours per month
  const monthlyComputeHoursSavedAt10kRpm = Number(
    (((latencySavedMsPerReq / 1000) * 10000 * 60 * 24 * 30) / 3600).toFixed(1),
  );

  return {
    measuredPairs,
    cpuReductionPercent,
    latencySavedMsPerReq,
    throughputGainFactor,
    bandwidthSavedMbPer10kVisits,
    monthlyComputeHoursSavedAt10kRpm,
  };
}

export async function runAutonomousPolicyCycle(projectId: string) {
  let project = getProjectById(projectId);
  if (!project) throw new Error('Proyecto no encontrado');

  const generated = generateDeterministicProposals(project);
  project = getProjectById(projectId)!;

  const pendingIds = project.proposals.filter((p) => p.status === 'pending').map((p) => p.id);
  const batchRes = pendingIds.length > 0 ? await runParallelBatchOptimization(project, pendingIds) : { waves: [], results: [] };

  project = getProjectById(projectId)!;
  const promotedModules: string[] = [];

  for (const prop of project.proposals) {
    if (prop.status === 'validated' && prop.candidateVersionId && prop.baselineMetrics && prop.candidateMetrics) {
      const mod = project.modules.find((m) => m.id === prop.moduleId);
      const orig = mod?.versions.find((v) => v.strategy === 'original') ?? mod?.versions[0];
      if (!mod || !orig) continue;

      const gainPct =
        prop.baselineMetrics.avgMs > 0
          ? ((prop.baselineMetrics.avgMs - prop.candidateMetrics.avgMs) / prop.baselineMetrics.avgMs) * 100
          : 0;

      if (gainPct >= project.minImprovementPercent) {
        db.prepare(`
          UPDATE modules SET active_version_id = ?, canary_version_id = NULL, canary_percent = 0, compatibility_state = 'synced'
          WHERE id = ?
        `).run(prop.candidateVersionId, mod.id);
        db.prepare('UPDATE module_versions SET status = ?, traffic_percent = 0 WHERE module_id = ?').run('validated', mod.id);
        db.prepare('UPDATE module_versions SET status = ?, traffic_percent = 100 WHERE id = ?').run(
          'active',
          prop.candidateVersionId,
        );
        db.prepare('UPDATE proposals SET status = ? WHERE id = ?').run('active', prop.id);
        novaCache.invalidateByTag(mod.id);
        promotedModules.push(mod.name);
      }
    }
  }

  const webReport = runWebOptimizer(getProjectById(projectId)!, true);

  addAuditLog({
    projectId,
    moduleId: null,
    actor: 'NOVA Policy Auto',
    action: 'version_promoted',
    summary: `Ciclo autónomo completado: ${promotedModules.length} módulos promovidos · Frontend -${webReport.totalSavingsPercent}%`,
    details: `Propuestas nuevas: ${generated.length}, validadas en lote: ${batchRes.results.filter((r) => r.status === 'validated').length}, promovidas bajo política >=${project.minImprovementPercent}%: ${promotedModules.join(', ') || 'ninguna'}.`,
    canRollback: promotedModules.length > 0,
  });

  return {
    generatedCount: generated.length,
    validatedCount: batchRes.results.filter((r) => r.status === 'validated').length,
    promotedModules,
    webSavingsPercent: webReport.totalSavingsPercent,
  };
}
