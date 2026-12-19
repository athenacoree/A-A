import 'dotenv/config';
import { execFileSync } from 'node:child_process';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import http from 'node:http';
import http2 from 'node:http2';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import zlib from 'node:zlib';
import type {
  ConsoleCommandResult,
  LanguageWeights,
  LivePageComparison,
  ProjectRecord,
  SystemOverview,
  TurboLayerState,
} from './src/types.ts';
import {
  getAuthStatus,
  getRequestOwnerId,
  isLoopbackRequest,
  loginAdmin,
  PRIMARY_ADMIN_OWNER_ID,
  requireAdminAuth,
  revokeSessionToken,
  setupInitialAdmin,
  verifyAdminRequest,
} from './server/auth.ts';
import {
  buildInstallTransparencyPlan,
  checkUpdateCompatibilityAndDrift,
  createUpdateSnapshotAndApply,
  detectHostingFromEvidence,
  executeAutoinstallPlan,
  inspectGithubRepository,
  listManagedInstallations,
  listOperationRecords,
  PLATFORM_CAPABILITY_MATRIX,
  rollbackInstallationSnapshot,
} from './server/autoinstall.ts';
import {
  clearOAuthCookie,
  consumeGithubOAuthState,
  createGithubAppInstallationToken,
  createGithubAuthUrl,
  exchangeGithubOAuthCode,
  getActiveConnectionFromSession,
  getConnectionTokenById,
  getGithubOAuthConfigStatus,
  GITHUB_PERMISSION_MATRIX,
  isAllowedRequestOrigin,
  listGithubAppInstallations,
  listProviderConnections,
  parseCookieHeader,
  renderOAuthCallbackHtml,
  revokeProviderConnection,
  saveProviderConnection,
  SESSION_COOKIE_NAME,
  setOAuthCookie,
  STATE_COOKIE_NAME,
  type GithubOperationKey,
} from './server/oauth.ts';
import {
  buildSecurityMonitorSnapshot,
  createSystemBackup,
  executeAutomationTask,
  listAutomationTasks,
  listBenchmarkRuns,
  listSystemBackups,
  recordMeasuredBenchmarkRun,
  scanTextForSecrets,
  toggleAutomationTask,
  verifyBackupRecovery,
} from './server/ops.ts';
import { generateAllPlatformBundles, generatePlatformBundle } from './server/platformKit.ts';
import {
  AUDIT_LIMITS,
  resolveAuditZipDownload,
  runExternalSiteAudit,
  sweepExpiredAuditTemps,
} from './server/siteAuditor.ts';
import { getVaultStatus } from './server/vault.ts';
import {
  addAuditLog,
  addSecurityEvent,
  db,
  defaultLanguageWeights,
  deleteProjectById,
  ensureReferenceWebAssets,
  getAllProjects,
  getAuditLogs,
  getProfilerSamples,
  getProjectById,
  getProjectByIdForOwner,
  getProjectOwnerId,
  getSecurityEvents,
  NOVA_DATA_DIR,
  recordProfilerSample,
  seedReferenceProject,
  verifyAuditChain,
} from './server/db.ts';
import { importProjectWorkspace } from './server/importer.ts';
import {
  getCircuitBreakerSnapshot,
  getWorkerPoolSize,
  invalidateWorker,
  invokeModuleVersion,
  isCircuitOpen,
  probeLanguageAdapters,
  recordModuleFailure,
  recordModuleSuccess,
  validateBridgeInput,
  validateCandidateAgainstBaseline,
} from './server/runtime.ts';
import { resolveSafePath } from './server/security.ts';
import {
  applyDependencyRecommendation,
  calculateProjectSavings,
  checkRateLimit,
  coalesceInFlight,
  generateDeterministicProposals,
  getFrontendAssetDiff,
  getRecentNetworkProbes,
  listWorkspaceFiles,
  measureCompressionSavings,
  novaCache,
  prepareAndValidateProposal,
  probeNetworkTarget,
  readWorkspaceFile,
  runAutonomousPolicyCycle,
  runModuleFuzzSuite,
  runMultiLayerCacheDiagnostics,
  runParallelBatchOptimization,
  runSqlIndexBenchmark,
  runWebOptimizer,
  scanProjectSecurity,
  updateOriginalSourceAndWatchCompatibility,
} from './server/turbo.ts';

seedReferenceProject();

export const app = express();
app.set('trust proxy', 1);
const PORT = Number(process.env.PORT) || 3000;
let activeHttpPort = PORT;
let activeH2Port: number | null = null;
let h2Server: http2.Http2SecureServer | null = null;
const activeH2Sessions = new Set<http2.Http2Session>();

// Strict security response headers
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// Differentiated JSON body size limits: 14 MB only on /api/projects/import, 2 MB elsewhere
const importJsonParser = express.json({ limit: '14mb' });
const defaultJsonParser = express.json({ limit: '2mb' });
app.use((req, res, next) => {
  if (req.path === '/api/projects/import') return importJsonParser(req, res, next);
  return defaultJsonParser(req, res, next);
});

// Real Gzip / Brotli HTTP response compression middleware for JSON API payloads
app.use((req, res, next) => {
  const origJson = res.json.bind(res);
  res.json = ((body: unknown) => {
    const rawBuf = Buffer.from(JSON.stringify(body), 'utf8');
    res.setHeader('Vary', 'Accept-Encoding');
    res.setHeader('X-Nova-Raw-Bytes', String(rawBuf.length));

    const skipCompression =
      req.headers['x-nova-bypass'] === '1' ||
      Boolean(res.locals.disableCompression) ||
      Boolean(res.getHeader('Content-Encoding'));

    if (!skipCompression && rawBuf.length >= 128) {
      const acceptEnc = String(req.headers['accept-encoding'] || '');
      if (/\bbr\b/i.test(acceptEnc)) {
        const br = zlib.brotliCompressSync(rawBuf, {
          params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 },
        });
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Encoding', 'br');
        res.setHeader('Content-Length', String(br.length));
        res.setHeader('X-Nova-Wire-Bytes', String(br.length));
        res.end(br);
        return res;
      }
      if (/\bgzip\b/i.test(acceptEnc)) {
        const gz = zlib.gzipSync(rawBuf, { level: 6 });
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Encoding', 'gzip');
        res.setHeader('Content-Length', String(gz.length));
        res.setHeader('X-Nova-Wire-Bytes', String(gz.length));
        res.end(gz);
        return res;
      }
    }

    res.setHeader('X-Nova-Wire-Bytes', String(rawBuf.length));
    return origJson(body);
  }) as typeof res.json;
  next();
});

// Global NOVA Shield rate limit guard on /api/projects/:id/invoke
app.use('/api/projects/:projectId/invoke', (req, res, next) => {
  const project = getProjectById(req.params.projectId);
  if (project?.turboState.shieldRateLimit) {
    const rl = checkRateLimit(req.ip || 'local', 400);
    res.setHeader('X-RateLimit-Remaining', String(rl.remaining));
    if (!rl.allowed) {
      addSecurityEvent({
        severity: 'blocked',
        category: 'rate_limit',
        message: 'Límite de peticiones excedido en endpoint protegido por NOVA Shield.',
        target: req.originalUrl,
      });
      res.status(429).json({ error: 'Límite de peticiones alcanzado (NOVA Shield Rate Limit).' });
      return;
    }
  }
  next();
});

// ---------------------------------------------------------------------------
// Authentication Endpoints (Admin Claim + Bearer Token Sessions)
// ---------------------------------------------------------------------------

app.get('/api/auth/status', (req, res) => {
  const auth = verifyAdminRequest(req);
  const status = getAuthStatus();
  res.json({
    ...status,
    authenticated: auth.ok,
  });
});

app.post('/api/auth/setup', (req, res) => {
  const rl = checkRateLimit(`auth_setup:${req.ip || 'local'}`, 20);
  if (!rl.allowed) {
    res.status(429).json({ error: 'Demasiados intentos de configuración.' });
    return;
  }
  try {
    const { passcode, bootstrapToken } = req.body as { passcode?: string; bootstrapToken?: string };
    const result = setupInitialAdmin(String(passcode || ''), {
      bootstrapToken: typeof bootstrapToken === 'string' ? bootstrapToken : undefined,
      isLoopback: isLoopbackRequest(req),
    });
    res.status(201).json({ token: result.token, status: { ...getAuthStatus(), authenticated: true } });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const code =
      msg.includes('bloqueada') || msg.includes('bootstrap')
        ? 403
        : msg.includes('ya existe') || msg.includes('ya está configurada')
          ? 409
          : 400;
    res.status(code).json({ error: msg });
  }
});

app.post('/api/auth/login', (req, res) => {
  const rl = checkRateLimit(`auth_login:${req.ip || 'local'}`, 25);
  if (!rl.allowed) {
    res.status(429).json({ error: 'Demasiados intentos de acceso. Espera un minuto.' });
    return;
  }
  const { passcode } = req.body as { passcode?: string };
  const result = loginAdmin(String(passcode || ''));
  if (!result.ok) {
    addSecurityEvent({
      severity: 'blocked',
      category: 'sandbox',
      message: 'Intento fallido de inicio de sesión administrativo en NOVA.',
      target: req.ip || 'local',
    });
    res.status(401).json({ error: result.reason || 'Credenciales inválidas.' });
    return;
  }
  res.json({ token: result.token, status: { ...getAuthStatus(), authenticated: true } });
});

app.post('/api/auth/logout', (req, res) => {
  const authHeader = String(req.headers.authorization || '');
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (token) revokeSessionToken(token);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Read-Only Overview & Project Metadata
// ---------------------------------------------------------------------------

app.get('/api/overview', (req, res) => {
  const auth = verifyAdminRequest(req);
  const ownerId = auth.ok ? auth.payload?.ownerId : undefined;
  const adapters = probeLanguageAdapters();
  const h2Active = Boolean(h2Server && h2Server.listening && activeH2Port);
  const overview: SystemOverview = {
    adapters,
    capabilities: {
      brotli: true,
      gzip: true,
      http2: h2Active,
      http2Port: h2Active ? activeH2Port : null,
      http3: false, // Host OS/Node does not expose QUIC HTTP/3 server natively
      sqlite: true,
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'),
      sandboxIsolation: 'prlimit (CPU/fsize/nofile/mem) + Node --permission + Python audit hook + env sanitizado',
      workerPoolActiveCount: getWorkerPoolSize(),
    },
    cacheStats: novaCache.stats(),
    securityEvents: auth.ok ? getSecurityEvents(30, ownerId) : [],
    recentNetworkProbes: auth.ok ? getRecentNetworkProbes() : [],
  };
  res.json(overview);
});

app.get('/api/projects', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  res.json(getAllProjects(ownerId));
});

app.get('/api/projects/:projectId', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos de acceso.' });
    return;
  }
  res.json({
    project,
    profilerSamples: getProfilerSamples(project.id, 100),
    auditLogs: getAuditLogs(project.id, 80),
  });
});

// ---------------------------------------------------------------------------
// Admin-Protected Administrative & Mutating Endpoints
// ---------------------------------------------------------------------------

app.post('/api/projects/import', requireAdminAuth, (req, res) => {
  try {
    const { name, description, origin, zipBase64, localPath, files } = req.body as {
      name: string;
      description?: string;
      origin: 'imported_zip' | 'imported_local' | 'imported_files';
      zipBase64?: string;
      localPath?: string;
      files?: Array<{ relativePath: string; content: string }>;
    };
    if (!name || !name.trim()) {
      res.status(400).json({ error: 'El nombre del proyecto es obligatorio.' });
      return;
    }
    const ownerId = getRequestOwnerId(req)!;
    const project = importProjectWorkspace({ name, description, origin, zipBase64, localPath, files, ownerId });
    res.status(201).json(project);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.patch('/api/projects/:projectId/turbo', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const { turboState, governanceMode, latencyThresholdMs, minImprovementPercent } = req.body as {
    turboState?: Partial<TurboLayerState>;
    governanceMode?: 'supervised' | 'policy_auto';
    latencyThresholdMs?: number;
    minImprovementPercent?: number;
  };

  const mergedTurbo: TurboLayerState = {
    ...project.turboState,
    ...(turboState || {}),
  };
  novaCache.configure(mergedTurbo.cacheMaxMb);

  db.prepare(`
    UPDATE projects
    SET turbo_state = ?, governance_mode = ?, latency_threshold_ms = ?, min_improvement_percent = ?, updated_at = ?
    WHERE id = ?
  `).run(
    JSON.stringify(mergedTurbo),
    governanceMode ?? project.governanceMode,
    latencyThresholdMs ?? project.latencyThresholdMs,
    minImprovementPercent ?? project.minImprovementPercent,
    new Date().toISOString(),
    project.id,
  );

  addAuditLog({
    projectId: project.id,
    moduleId: null,
    actor: 'Usuario / NOVA TURBO',
    action: 'turbo_layer_updated',
    summary: 'Configuración de capas NOVA TURBO actualizada',
    details: `Caché: ${mergedTurbo.cacheEnabled ? 'ON' : 'OFF'} · Compresión HTTP: ${mergedTurbo.httpCompression ? 'ON' : 'OFF'} · Coalescing: ${mergedTurbo.httpCoalescing ? 'ON' : 'OFF'} · IA Opcional: ${mergedTurbo.aiOptionalEnabled ? 'ON' : 'OFF'}`,
    canRollback: false,
  });

  res.json(getProjectById(project.id));
});

app.post('/api/projects/:projectId/profile', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const runsPerModule = Math.min(8, Math.max(1, Number((req.body as { runs?: number })?.runs ?? 3)));
  const samples = [];

  try {
    for (const mod of project.modules) {
      const activeVer = mod.versions.find((v) => v.id === mod.activeVersionId) ?? mod.versions[0];
      if (!activeVer) continue;

      const latencies: number[] = [];
      let peakMem = 0;

      for (let i = 0; i < runsPerModule; i++) {
        const result = await invokeModuleVersion(project.id, mod.id, activeVer, mod.contract.sampleInput);
        const comp = project.turboState.httpCompression
          ? measureCompressionSavings(result.output)
          : { rawBytes: Buffer.byteLength(JSON.stringify(result.output)), bestRatio: 1 };

        latencies.push(result.computeMs);
        if (result.memoryKb > peakMem) peakMem = result.memoryKb;

        const s = recordProfilerSample({
          projectId: project.id,
          moduleId: mod.id,
          versionId: activeVer.id,
          language: activeVer.language,
          endpoint: `/api/projects/${project.id}/invoke/${mod.id}`,
          causeCategory: activeVer.language === 'python' ? 'code' : 'bridge',
          totalMs: result.totalMs,
          computeMs: result.computeMs,
          bridgeMs: result.bridgeMs,
          memoryKb: result.memoryKb,
          payloadBytes: comp.rawBytes,
          statusCode: 200,
          cacheStatus: 'MISS',
          compressionRatio: comp.bestRatio,
          protocol: h2Server?.listening ? 'h2+pool' : 'http/1.1+pool',
        });
        samples.push(s);
      }

      const sorted = [...latencies].sort((a, b) => a - b);
      const avg = Number((sorted.reduce((a, b) => a + b, 0) / sorted.length).toFixed(3));
      const p95 = sorted[Math.min(sorted.length - 1, Math.ceil(0.95 * sorted.length) - 1)];

      db.prepare(`
        UPDATE modules SET last_avg_ms = ?, last_p95_ms = ?, last_memory_kb = ?, call_count = call_count + ?
        WHERE id = ?
      `).run(avg, p95, peakMem, runsPerModule, mod.id);
    }

    addAuditLog({
      projectId: project.id,
      moduleId: null,
      actor: 'NOVA PROFILER',
      action: 'profile_run',
      summary: `Perfilado real ejecutado (${runsPerModule} iteraciones × ${project.modules.length} módulos)`,
      details: 'Mediciones reales de computeMs, bridgeMs, memoryKb y compresión registradas en SQLite.',
      canRollback: false,
    });

    res.json({
      project: getProjectById(project.id),
      samples,
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

// Low-level raw wire-byte HTTP/1.1 request helper (never auto-decompresses)
function rawHttp1Get(urlStr: string, headers: Record<string, string>): Promise<{
  status: number;
  wireBytes: number;
  cache: string;
  encoding: string;
}> {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = http.request(
      {
        hostname: u.hostname,
        port: Number(u.port),
        path: `${u.pathname}${u.search}`,
        method: 'GET',
        headers,
      },
      (resp) => {
        let wireBytes = 0;
        resp.on('data', (chunk: Buffer) => {
          wireBytes += chunk.length;
        });
        resp.on('end', () => {
          resolve({
            status: resp.statusCode || 0,
            wireBytes,
            cache: String(resp.headers['x-nova-cache'] || 'MISS'),
            encoding: String(resp.headers['content-encoding'] || 'identity'),
          });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

// Low-level multiplexed HTTP/2 client wave helper (counts actual compressed wire chunks on H2 stream)
function rawHttp2Wave(port: number, pathStr: string, concurrency: number, headers: Record<string, string>): Promise<
  Array<{ status: number; wireBytes: number; cache: string; encoding: string }>
> {
  return new Promise((resolve, reject) => {
    const client = http2.connect(`https://127.0.0.1:${port}`, { rejectUnauthorized: false });
    client.on('error', reject);

    const tasks = Array.from({ length: concurrency }, () =>
      new Promise<{ status: number; wireBytes: number; cache: string; encoding: string }>((resStream, rejStream) => {
        const stream = client.request({
          ':method': 'GET',
          ':path': pathStr,
          ...headers,
        });
        let status = 0;
        let cache = 'MISS';
        let encoding = 'identity';
        let wireBytes = 0;
        stream.on('response', (hdrs) => {
          status = Number(hdrs[':status'] || 0);
          cache = String(hdrs['x-nova-cache'] || 'MISS');
          encoding = String(hdrs['content-encoding'] || 'identity');
        });
        stream.on('data', (chunk: Buffer) => {
          wireBytes += chunk.length;
        });
        stream.on('end', () => resStream({ status, wireBytes, cache, encoding }));
        stream.on('error', rejStream);
        stream.end();
      }),
    );

    Promise.all(tasks)
      .then((results) => {
        client.close();
        resolve(results);
      })
      .catch((err) => {
        client.close();
        reject(err);
      });
  });
}

// Real HTTP/1.1 vs HTTP/2 + Brotli + Coalescing + Cache benchmark measuring real socket wire bytes
app.post('/api/projects/:projectId/turbo/http-bench', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project || project.modules.length === 0) {
    res.status(404).json({ error: 'Proyecto o módulos no encontrados' });
    return;
  }
  const mod = project.modules[0];
  const reqPath = `/api/projects/${project.id}/invoke/${mod.id}`;
  const baseUrl = `http://127.0.0.1:${activeHttpPort}${reqPath}`;
  const concurrency = 6;

  // 1. Direct uncached, uncompressed HTTP/1.1 baseline
  const rawStart = process.hrtime.bigint();
  const rawResponses = await Promise.all(
    Array.from({ length: concurrency }, () =>
      rawHttp1Get(baseUrl, {
        'Cache-Control': 'no-store',
        'X-Nova-Bypass': '1',
        'Accept-Encoding': 'identity',
      }),
    ),
  );
  const rawDurationMs = Number((Number(process.hrtime.bigint() - rawStart) / 1e6).toFixed(2));
  const rawBytes = rawResponses.reduce((acc, r) => acc + r.wireBytes, 0);

  // 2. NOVA TURBO enabled: real multiplexed HTTP/2 (when active) + coalescing + Brotli + cache
  novaCache.invalidateByTag(mod.id);
  const useH2 = Boolean(h2Server && h2Server.listening && activeH2Port);

  const turboStart = process.hrtime.bigint();
  const turboResponses = useH2
    ? await rawHttp2Wave(activeH2Port!, reqPath, concurrency, { 'accept-encoding': 'br, gzip' })
    : await Promise.all(
        Array.from({ length: concurrency }, () =>
          rawHttp1Get(baseUrl, { 'Accept-Encoding': 'br, gzip' }),
        ),
      );
  const turboWarmStart = process.hrtime.bigint();
  const warmResponses = useH2
    ? await rawHttp2Wave(activeH2Port!, reqPath, concurrency, { 'accept-encoding': 'br, gzip' })
    : await Promise.all(
        Array.from({ length: concurrency }, () =>
          rawHttp1Get(baseUrl, { 'Accept-Encoding': 'br, gzip' }),
        ),
      );
  const turboColdMs = Number((Number(turboWarmStart - turboStart) / 1e6).toFixed(2));
  const turboWarmMs = Number((Number(process.hrtime.bigint() - turboWarmStart) / 1e6).toFixed(2));
  const turboBytes = warmResponses.reduce((acc, r) => acc + r.wireBytes, 0);

  res.json({
    moduleName: mod.name,
    concurrency,
    protocolBaseline: 'http/1.1',
    protocolTurbo: useH2 ? 'h2' : 'http/1.1',
    encodingTurbo: warmResponses[0]?.encoding || 'identity',
    baselineTotalMs: rawDurationMs,
    baselineBytes: rawBytes,
    turboCoalescedMs: turboColdMs,
    turboCachedMs: turboWarmMs,
    turboBytes,
    speedupFactor: turboWarmMs > 0 ? Number((rawDurationMs / turboWarmMs).toFixed(1)) : 1,
    cacheStats: novaCache.stats(),
    firstWaveCacheStatuses: turboResponses.map((r) => r.cache),
    warmWaveCacheStatuses: warmResponses.map((r) => r.cache),
  });
});

// Shared module invocation logic used by BOTH HTTP/1.1 (Express) and HTTP/2 (node:http2)
async function executeModuleRequest(opts: {
  projectId: string;
  moduleId: string;
  method: string;
  headers: Record<string, string | string[] | undefined>;
  body: Record<string, unknown> | undefined;
  endpointUrl: string;
  protocol: string;
}): Promise<{
  status: number;
  headers: Record<string, string>;
  body: unknown;
  allowCompression: boolean;
}> {
  const reqStart = process.hrtime.bigint();
  const project = getProjectById(opts.projectId);
  if (!project) {
    return { status: 404, headers: {}, body: { error: 'Proyecto no encontrado' }, allowCompression: false };
  }
  const mod = project.modules.find((m) => m.id === opts.moduleId);
  if (!mod) {
    return { status: 404, headers: {}, body: { error: 'Módulo no encontrado' }, allowCompression: false };
  }

  const bypassHeader = opts.headers['x-nova-bypass'] === '1';
  const inputPayload =
    opts.method === 'POST' && opts.body && Object.keys(opts.body).length > 0
      ? opts.body
      : mod.contract.sampleInput;

  const schemaCheck = validateBridgeInput(mod.contract, inputPayload);
  if (!schemaCheck.valid) {
    addSecurityEvent({
      severity: 'blocked',
      category: 'input_validation',
      message: `Contrato de entrada rechazado en ${mod.name}: ${schemaCheck.errors.join(' ')}`,
      target: opts.endpointUrl,
    });
    return {
      status: 400,
      headers: {},
      body: { error: 'Validación estricta de contrato NOVA Bridge fallida', details: schemaCheck.errors },
      allowCompression: false,
    };
  }

  const cachePolicy = novaCache.canCacheHttpRequest(opts.headers, opts.method);
  const cacheKey = `http:${project.id}:${mod.id}:${mod.activeVersionId}:${mod.canaryPercent}`;
  const allowComp = project.turboState.httpCompression && !bypassHeader;

  if (project.turboState.cacheEnabled && !bypassHeader && cachePolicy.allowed) {
    const cached = novaCache.get<{ output: unknown; versionLabel: string; language: string }>(cacheKey);
    if (cached) {
      const elapsedMs = Number((Number(process.hrtime.bigint() - reqStart) / 1e6).toFixed(3));
      const comp = measureCompressionSavings(cached);
      recordProfilerSample({
        projectId: project.id,
        moduleId: mod.id,
        versionId: mod.activeVersionId,
        language: cached.language as ProjectRecord['primaryLanguage'],
        endpoint: opts.endpointUrl,
        causeCategory: 'cache_hit',
        totalMs: elapsedMs,
        computeMs: elapsedMs,
        bridgeMs: 0,
        memoryKb: 0,
        payloadBytes: comp.rawBytes,
        statusCode: 200,
        cacheStatus: 'HIT',
        compressionRatio: allowComp ? comp.bestRatio : 1,
        protocol: `${opts.protocol}+cache`,
      });
      return {
        status: 200,
        headers: { 'X-Nova-Cache': 'HIT', 'X-Nova-Protocol': opts.protocol },
        body: { ...cached, cacheStatus: 'HIT' },
        allowCompression: allowComp,
      };
    }
  }

  if (!cachePolicy.allowed && (opts.headers.authorization || opts.headers.cookie)) {
    addSecurityEvent({
      severity: 'info',
      category: 'cache_privacy',
      message: `NOVA Cache excluyó respuesta privada (${cachePolicy.reason}).`,
      target: opts.endpointUrl,
    });
  }

  const origVer = mod.versions.find((v) => v.strategy === 'original') ?? mod.versions[0];
  const circuit = isCircuitOpen(mod.id);
  let chosenVer = mod.versions.find((v) => v.id === mod.activeVersionId) ?? origVer;
  let circuitFallback = false;

  if (circuit.open) {
    chosenVer = origVer;
    circuitFallback = true;
  } else if (mod.canaryVersionId && mod.canaryPercent > 0) {
    if (Math.random() * 100 < mod.canaryPercent) {
      const c = mod.versions.find((v) => v.id === mod.canaryVersionId);
      if (c) chosenVer = c;
    }
  }

  try {
    const execFn = async () => invokeModuleVersion(project.id, mod.id, chosenVer, inputPayload);
    const { value: result, coalesced } =
      project.turboState.httpCoalescing && !bypassHeader && opts.method === 'GET'
        ? await coalesceInFlight(cacheKey, execFn)
        : { value: await execFn(), coalesced: false };

    recordModuleSuccess(mod.id);

    const responseBody = {
      output: result.output,
      versionId: chosenVer.id,
      versionLabel: chosenVer.label,
      language: chosenVer.language,
      computeMs: result.computeMs,
      bridgeMs: result.bridgeMs,
      coalesced,
      circuitFallback,
      circuitState: getCircuitBreakerSnapshot(mod.id).state,
      cacheStatus: !cachePolicy.allowed ? 'BYPASS' : 'MISS',
    };

    if (project.turboState.cacheEnabled && !bypassHeader && cachePolicy.allowed) {
      novaCache.set(cacheKey, responseBody, 'http', project.turboState.cacheTtlMs, [project.id, mod.id]);
    }

    return {
      status: 200,
      headers: { 'X-Nova-Cache': responseBody.cacheStatus, 'X-Nova-Protocol': opts.protocol },
      body: responseBody,
      allowCompression: allowComp,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    recordModuleFailure(project.id, mod.id, errMsg);
    if (chosenVer.id !== origVer.id) {
      try {
        const fallback = await invokeModuleVersion(project.id, mod.id, origVer, inputPayload);
        return {
          status: 200,
          headers: { 'X-Nova-Cache': 'BYPASS', 'X-Nova-Protocol': opts.protocol },
          body: {
            output: fallback.output,
            versionId: origVer.id,
            versionLabel: origVer.label,
            language: origVer.language,
            computeMs: fallback.computeMs,
            bridgeMs: fallback.bridgeMs,
            coalesced: false,
            circuitFallback: true,
            cacheStatus: 'BYPASS',
          },
          allowCompression: allowComp,
        };
      } catch {
        // Ignore if original also failed
      }
    }
    return { status: 500, headers: {}, body: { error: errMsg }, allowCompression: false };
  }
}

// Access check for module invocation & preview: public only for demo reference project, owner-scoped for all others
function canAccessProjectPubliclyOrAsOwner(projectId: string, headers: Record<string, string | string[] | undefined>): {
  allowed: boolean;
  status: number;
  error?: string;
} {
  const owner = getProjectOwnerId(projectId);
  if (!owner) return { allowed: false, status: 404, error: 'Proyecto no encontrado' };
  if (projectId === 'py-commerce-engine' && owner === PRIMARY_ADMIN_OWNER_ID) {
    return { allowed: true, status: 200 };
  }
  const fakeReq = { headers } as unknown as Request;
  const auth = verifyAdminRequest(fakeReq);
  if (!auth.ok || !auth.payload?.ownerId) {
    return { allowed: false, status: 401, error: 'Autenticación requerida para acceder a este proyecto privado.' };
  }
  if (auth.payload.ownerId !== owner) {
    return { allowed: false, status: 403, error: 'Acceso denegado: el proyecto pertenece a otro usuario.' };
  }
  return { allowed: true, status: 200 };
}

// Real module endpoint routed through NOVA HTTP, NOVA CACHE, NOVA SHIELD, and NOVA BRIDGE
app.all('/api/projects/:projectId/invoke/:moduleId', async (req, res) => {
  const access = canAccessProjectPubliclyOrAsOwner(req.params.projectId, req.headers);
  if (!access.allowed) {
    res.status(access.status).json({ error: access.error });
    return;
  }
  const result = await executeModuleRequest({
    projectId: req.params.projectId,
    moduleId: req.params.moduleId,
    method: req.method,
    headers: req.headers,
    body: req.body as Record<string, unknown>,
    endpointUrl: req.originalUrl,
    protocol: 'http/1.1',
  });
  for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
  if (!result.allowCompression) res.locals.disableCompression = true;
  res.status(result.status).json(result.body);
});

app.post('/api/projects/:projectId/analyze', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const created = generateDeterministicProposals(project);
  res.json({ created, project: getProjectByIdForOwner(project.id, ownerId) });
});

app.post('/api/projects/:projectId/proposals/:proposalId/prepare', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const prop = project.proposals.find((p) => p.id === req.params.proposalId);
  if (!prop) {
    res.status(404).json({ error: 'Propuesta no encontrada' });
    return;
  }
  try {
    const { useOptionalAi, simulateRegressionTest } = req.body as {
      useOptionalAi?: boolean;
      simulateRegressionTest?: boolean;
    };
    const updated = await prepareAndValidateProposal(project, prop, {
      useOptionalAi,
      simulateRegressionTest,
    });
    res.json({ proposal: updated, project: getProjectById(project.id) });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/proposals/batch', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const { proposalIds } = req.body as { proposalIds?: string[] };
  const targetIds =
    Array.isArray(proposalIds) && proposalIds.length > 0
      ? proposalIds
      : project.proposals.filter((p) => p.status === 'pending').map((p) => p.id);

  try {
    const batch = await runParallelBatchOptimization(project, targetIds);
    res.json({ ...batch, project: getProjectByIdForOwner(project.id, ownerId) });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/modules/:moduleId/deploy', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const mod = project.modules.find((m) => m.id === req.params.moduleId);
  if (!mod) {
    res.status(404).json({ error: 'Módulo no encontrado' });
    return;
  }

  const { versionId, mode, canaryPercent } = req.body as {
    versionId: string;
    mode: 'active' | 'canary' | 'shadow';
    canaryPercent?: number;
  };
  const targetVer = mod.versions.find((v) => v.id === versionId);
  if (!targetVer) {
    res.status(404).json({ error: 'Versión no encontrada' });
    return;
  }
  if (targetVer.status === 'rejected') {
    res.status(400).json({ error: 'NOVA Shield bloquea activar una versión rechazada por validación.' });
    return;
  }

  const originalVer = mod.versions.find((v) => v.strategy === 'original') ?? mod.versions[0];

  if (mode === 'shadow') {
    const shadowValidation = await validateCandidateAgainstBaseline(
      project.id,
      mod.id,
      originalVer,
      targetVer,
      mod.contract,
    );
    addAuditLog({
      projectId: project.id,
      moduleId: mod.id,
      actor: 'NOVA Deployer (Shadow)',
      action: shadowValidation.passed ? 'validation_passed' : 'validation_failed',
      summary: `Prueba Shadow Traffic en ${mod.name}: ${shadowValidation.passed ? '100% paridad en vivo' : 'divergencia detectada'}`,
      details: shadowValidation.summary,
      canRollback: false,
    });
    res.json({ shadowResult: shadowValidation, project: getProjectById(project.id) });
    return;
  }

  if (mode === 'canary') {
    const pct = Math.min(95, Math.max(5, Number(canaryPercent ?? 25)));
    db.prepare('UPDATE modules SET canary_version_id = ?, canary_percent = ? WHERE id = ?').run(
      targetVer.id,
      pct,
      mod.id,
    );
    db.prepare('UPDATE module_versions SET status = ?, traffic_percent = ? WHERE id = ?').run(
      'canary',
      pct,
      targetVer.id,
    );
    db.prepare('UPDATE module_versions SET traffic_percent = ? WHERE id = ?').run(
      100 - pct,
      mod.activeVersionId,
    );
    addAuditLog({
      projectId: project.id,
      moduleId: mod.id,
      actor: 'NOVA Deployer',
      action: 'canary_updated',
      summary: `Despliegue Canary en ${mod.name}: ${pct}% → ${targetVer.label}`,
      details: `${100 - pct}% del tráfico permanece protegido en la versión actual.`,
      canRollback: true,
      rollbackTargetVersionId: originalVer.id,
    });
  } else {
    const prevId = mod.activeVersionId;
    db.prepare(`
      UPDATE modules SET active_version_id = ?, canary_version_id = NULL, canary_percent = 0, compatibility_state = 'synced'
      WHERE id = ?
    `).run(targetVer.id, mod.id);
    db.prepare('UPDATE module_versions SET status = ?, traffic_percent = 0 WHERE module_id = ?').run(
      'validated',
      mod.id,
    );
    db.prepare('UPDATE module_versions SET status = ?, traffic_percent = 100 WHERE id = ?').run(
      'active',
      targetVer.id,
    );
    db.prepare('UPDATE proposals SET status = ? WHERE candidate_version_id = ?').run('active', targetVer.id);

    addAuditLog({
      projectId: project.id,
      moduleId: mod.id,
      actor: 'NOVA Deployer',
      action: 'version_promoted',
      summary: `Activación al 100% en ${mod.name}: ${targetVer.label}`,
      details: `Versión anterior (${prevId}) conservada intacta para rollback inmediato.`,
      canRollback: true,
      rollbackTargetVersionId: originalVer.id,
    });
  }

  novaCache.invalidateByTag(mod.id);
  res.json({ project: getProjectById(project.id) });
});

app.post('/api/projects/:projectId/modules/:moduleId/rollback', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const mod = project.modules.find((m) => m.id === req.params.moduleId);
  if (!mod) {
    res.status(404).json({ error: 'Módulo no encontrado' });
    return;
  }
  const originalVer = mod.versions.find((v) => v.strategy === 'original') ?? mod.versions[0];
  if (!originalVer) {
    res.status(400).json({ error: 'No existe versión original para restaurar.' });
    return;
  }

  const prevId = mod.activeVersionId;
  const reason = (req.body as { reason?: string })?.reason || 'Reversión solicitada por el usuario desde NOVA WEB';

  db.prepare(`
    UPDATE modules SET active_version_id = ?, canary_version_id = NULL, canary_percent = 0, compatibility_state = 'synced'
    WHERE id = ?
  `).run(originalVer.id, mod.id);
  db.prepare('UPDATE module_versions SET status = ?, traffic_percent = 0 WHERE module_id = ? AND id != ?').run(
    'rolled_back',
    mod.id,
    originalVer.id,
  );
  db.prepare('UPDATE module_versions SET status = ?, traffic_percent = 100 WHERE id = ?').run(
    'active',
    originalVer.id,
  );
  db.prepare('UPDATE proposals SET status = ? WHERE module_id = ? AND status = ?').run(
    'rolled_back',
    mod.id,
    'active',
  );

  novaCache.invalidateByTag(mod.id);

  addAuditLog({
    projectId: project.id,
    moduleId: mod.id,
    actor: 'NOVA Rollback',
    action: 'rollback_executed',
    summary: `Rollback instantáneo ejecutado en ${mod.name} → ${originalVer.label}`,
    details: `Motivo: ${reason}. Versión previa (${prevId}) desactivada manteniendo su código para inspección.`,
    canRollback: false,
  });

  res.json({ project: getProjectById(project.id) });
});

app.post('/api/projects/:projectId/modules/:moduleId/update-source', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const mod = project.modules.find((m) => m.id === req.params.moduleId);
  if (!mod) {
    res.status(404).json({ error: 'Módulo no encontrado' });
    return;
  }
  const { sourceCode } = req.body as { sourceCode: string };
  if (!sourceCode || typeof sourceCode !== 'string') {
    res.status(400).json({ error: 'Código fuente inválido.' });
    return;
  }
  try {
    const watchResult = await updateOriginalSourceAndWatchCompatibility(project, mod, sourceCode);
    novaCache.invalidateByTag(mod.id);
    res.json({ ...watchResult, project: getProjectByIdForOwner(project.id, ownerId) });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/dependencies/:depId/apply', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const dep = project.dependencies.find((d) => d.id === req.params.depId);
  if (!dep) {
    res.status(404).json({ error: 'Dependencia no encontrada' });
    return;
  }
  try {
    const swapResult = await applyDependencyRecommendation(project, dep);
    res.json({ ...swapResult, project: getProjectByIdForOwner(project.id, ownerId) });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/web-optimizer', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const apply = Boolean((req.body as { apply?: boolean })?.apply);
  const report = runWebOptimizer(project, apply);
  if (apply) {
    const updatedTurbo: TurboLayerState = { ...project.turboState, webOptimizerEnabled: true };
    db.prepare('UPDATE projects SET turbo_state = ? WHERE id = ?').run(JSON.stringify(updatedTurbo), project.id);
  }
  res.json({ report, project: getProjectById(project.id) });
});

app.post('/api/network/probe', requireAdminAuth, async (req, res) => {
  const { url } = req.body as { url?: string };
  if (!url) {
    res.status(400).json({ error: 'URL requerida' });
    return;
  }
  const result = await probeNetworkTarget(url);
  res.json({ result, recentProbes: getRecentNetworkProbes(), securityEvents: getSecurityEvents(20) });
});

app.post('/api/cache/clear', requireAdminAuth, (_req, res) => {
  novaCache.clear();
  res.json({ cacheStats: novaCache.stats() });
});

app.get('/api/projects/:projectId/files', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  res.json({ files: listWorkspaceFiles(project) });
});

app.get('/api/projects/:projectId/files/content', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const relPath = String(req.query.path || '');
  if (!relPath) {
    res.status(400).json({ error: 'Parámetro path requerido' });
    return;
  }
  try {
    res.json(readWorkspaceFile(project, relPath));
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.delete('/api/projects/:projectId', requireAdminAuth, (req, res) => {
  try {
    const ownerId = getRequestOwnerId(req)!;
    const project = getProjectByIdForOwner(req.params.projectId, ownerId);
    if (!project) {
      res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
      return;
    }
    for (const m of project.modules) {
      for (const v of m.versions) invalidateWorker(v.id);
    }
    deleteProjectById(req.params.projectId, ownerId);
    novaCache.invalidateByTag(req.params.projectId);
    res.json({ deleted: true });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.patch('/api/projects/:projectId/weights', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const incoming = req.body as Partial<LanguageWeights>;
  const merged: LanguageWeights = {
    ...defaultLanguageWeights(),
    ...project.languageWeights,
    ...incoming,
  };
  db.prepare('UPDATE projects SET language_weights = ?, updated_at = ? WHERE id = ?').run(
    JSON.stringify(merged),
    new Date().toISOString(),
    project.id,
  );
  addAuditLog({
    projectId: project.id,
    moduleId: null,
    actor: 'Selector de Lenguaje',
    action: 'turbo_layer_updated',
    summary: 'Pesos de selección automática de lenguaje actualizados',
    details: `Velocidad ${merged.speed} · Concurrencia ${merged.concurrency} · Memoria ${merged.memory} · Compatibilidad ${merged.compatibility} · Mantenimiento ${merged.maintainability}`,
    canRollback: false,
  });
  res.json({ project: getProjectByIdForOwner(project.id, ownerId) });
});

app.post('/api/projects/:projectId/security/scan', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const findings = scanProjectSecurity(project);
  res.json({ findings, scannedAt: new Date().toISOString() });
});

app.post('/api/projects/:projectId/modules/:moduleId/fuzz', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  try {
    const fuzzResult = await runModuleFuzzSuite(project, req.params.moduleId);
    res.json(fuzzResult);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/policy-cycle', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  try {
    const summary = await runAutonomousPolicyCycle(req.params.projectId);
    res.json({ summary, project: getProjectByIdForOwner(req.params.projectId, ownerId) });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/load-test', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project || project.modules.length === 0) {
    res.status(404).json({ error: 'Proyecto o módulos no encontrados' });
    return;
  }
  const body = req.body as {
    moduleId?: string;
    concurrency?: number;
    iterations?: number;
    privateAuth?: boolean;
  };
  const mod = project.modules.find((m) => m.id === body.moduleId) ?? project.modules[0];
  const concurrency = Math.min(20, Math.max(1, Number(body.concurrency ?? 6)));
  const waves = Math.min(12, Math.max(1, Number(body.iterations ?? 3)));
  const privateAuth = Boolean(body.privateAuth);

  const url = `http://127.0.0.1:${activeHttpPort}/api/projects/${project.id}/invoke/${mod.id}`;
  const latencies: number[] = [];
  let cacheHits = 0;
  let cacheBypasses = 0;
  let cacheMisses = 0;
  let totalWireBytes = 0;
  let errors = 0;

  const tStart = process.hrtime.bigint();
  for (let w = 0; w < waves; w++) {
    const batch = await Promise.all(
      Array.from({ length: concurrency }, async () => {
        const t0 = process.hrtime.bigint();
        const headers: Record<string, string> = { 'Accept-Encoding': 'br, gzip' };
        if (privateAuth) headers.Authorization = 'Bearer nova-private-session';
        const r = await rawHttp1Get(url, headers);
        const dt = Number(process.hrtime.bigint() - t0) / 1e6;
        if (r.status < 200 || r.status >= 400) errors += 1;
        if (r.cache === 'HIT') cacheHits += 1;
        else if (r.cache === 'BYPASS') cacheBypasses += 1;
        else cacheMisses += 1;
        totalWireBytes += r.wireBytes;
        return dt;
      }),
    );
    latencies.push(...batch);
  }
  const totalWallMs = Number((Number(process.hrtime.bigint() - tStart) / 1e6).toFixed(2));
  const sorted = [...latencies].sort((a, b) => a - b);
  const pct = (p: number) => {
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
    return Number((sorted[idx] ?? 0).toFixed(2));
  };

  res.json({
    moduleName: mod.name,
    totalRequests: latencies.length,
    concurrency,
    privateAuth,
    totalWallMs,
    reqPerSec: totalWallMs > 0 ? Number(((latencies.length * 1000) / totalWallMs).toFixed(1)) : 0,
    p50Ms: pct(50),
    p95Ms: pct(95),
    p99Ms: pct(99),
    cacheHits,
    cacheMisses,
    cacheBypasses,
    totalWireBytes,
    errors,
  });
});

app.get('/api/projects/:projectId/export', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const payload = {
    exportedAt: new Date().toISOString(),
    novaVersion: '2.1-TURBO',
    manifest: {
      projectId: project.id,
      name: project.name,
      primaryLanguage: project.primaryLanguage,
      governanceMode: project.governanceMode,
      turboState: project.turboState,
      languageWeights: project.languageWeights,
      activeModuleVersions: project.modules.map((m) => ({
        moduleId: m.id,
        name: m.name,
        filePath: m.filePath,
        activeVersionId: m.activeVersionId,
        canaryPercent: m.canaryPercent,
      })),
    },
    savings: calculateProjectSavings(project),
    webReport: project.webReport,
    proposals: project.proposals,
    auditLogs: getAuditLogs(project.id, 100),
  };
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="${project.id}-nova-report.json"`);
  res.send(JSON.stringify(payload, null, 2));
});

app.get('/api/projects/:projectId/frontend-diff', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  res.json({ diffs: getFrontendAssetDiff(project) });
});

app.get('/api/projects/:projectId/savings', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  res.json(calculateProjectSavings(project));
});

app.post('/api/projects/:projectId/cache/layers-diag', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  res.json(runMultiLayerCacheDiagnostics(project));
});

app.post('/api/data/sql-bench', requireAdminAuth, (req, res) => {
  const action = ((req.body as { action?: 'measure' | 'create' | 'drop' })?.action ?? 'measure') as
    | 'measure'
    | 'create'
    | 'drop';
  res.json(runSqlIndexBenchmark(action));
});

// Live Preview Static Asset Resolver (Path-confined, image/text MIME + real br/gzip)
function resolvePreviewPayload(
  projectId: string,
  variant: 'original' | 'optimized',
  subPath: string,
  acceptEncoding: string,
): { status: number; headers: Record<string, string>; body: Buffer } {
  const project = getProjectById(projectId);
  if (!project) {
    return { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' }, body: Buffer.from('Proyecto no encontrado') };
  }
  if (projectId === 'py-commerce-engine') ensureReferenceWebAssets(project.workspacePath);
  if (variant === 'optimized') {
    const optDir = path.join(project.workspacePath, 'public-optimized');
    if (!fs.existsSync(optDir)) {
      runWebOptimizer(project, true);
    }
  }
  const folder = variant === 'optimized' ? 'public-optimized' : 'public';
  const cleanRel = subPath.replace(/^\/+/, '') || 'index.html';
  const targetDir = path.resolve(project.workspacePath, folder);

  let resolved: string;
  try {
    resolved = resolveSafePath(targetDir, cleanRel);
  } catch {
    return { status: 403, headers: { 'Content-Type': 'text/plain; charset=utf-8' }, body: Buffer.from('Acceso denegado') };
  }

  if (!fs.existsSync(resolved) || fs.lstatSync(resolved).isDirectory()) {
    return { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' }, body: Buffer.from('Asset no encontrado') };
  }

  const content = fs.readFileSync(resolved);
  const ext = path.extname(resolved).toLowerCase();
  const mime =
    ext === '.html' || ext === '.htm'
      ? 'text/html; charset=utf-8'
      : ext === '.css'
        ? 'text/css; charset=utf-8'
        : ext === '.js' || ext === '.mjs'
          ? 'application/javascript; charset=utf-8'
          : ext === '.png'
            ? 'image/png'
            : ext === '.jpg' || ext === '.jpeg'
              ? 'image/jpeg'
              : ext === '.webp'
                ? 'image/webp'
                : ext === '.svg'
                  ? 'image/svg+xml'
                  : 'application/octet-stream';

  const isTextCompressible = /\.(html?|css|m?js|svg|json)$/i.test(ext);
  const headers: Record<string, string> = {
    'Content-Type': mime,
    'X-Nova-Raw-Bytes': String(content.length),
    Vary: 'Accept-Encoding',
  };

  if (variant === 'optimized') {
    headers['Cache-Control'] = ext === '.html' || ext === '.htm' ? 'public, max-age=60' : 'public, max-age=3600';
    if (isTextCompressible) {
      if (/\bbr\b/i.test(acceptEncoding)) {
        const br = zlib.brotliCompressSync(content, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } });
        headers['Content-Encoding'] = 'br';
        headers['X-Nova-Wire-Bytes'] = String(br.length);
        return { status: 200, headers, body: br };
      }
      if (/\bgzip\b/i.test(acceptEncoding)) {
        const gz = zlib.gzipSync(content, { level: 6 });
        headers['Content-Encoding'] = 'gzip';
        headers['X-Nova-Wire-Bytes'] = String(gz.length);
        return { status: 200, headers, body: gz };
      }
    }
  } else {
    headers['Cache-Control'] = 'no-store';
  }

  headers['X-Nova-Wire-Bytes'] = String(content.length);
  return { status: 200, headers, body: content };
}

function servePreviewAsset(
  projectId: string,
  variant: 'original' | 'optimized',
  subPath: string,
  req: Request,
  res: Response,
) {
  const access = canAccessProjectPubliclyOrAsOwner(projectId, req.headers);
  if (!access.allowed) {
    res.status(access.status).send(access.error || 'Acceso denegado');
    return;
  }
  const result = resolvePreviewPayload(
    projectId,
    variant,
    subPath,
    String(req.headers['accept-encoding'] || ''),
  );
  for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v);
  res.status(result.status).send(result.body);
}

app.get('/preview/:projectId/original', (req, res) => {
  servePreviewAsset(req.params.projectId, 'original', 'index.html', req, res);
});
app.get('/preview/:projectId/original/*', (req, res) => {
  servePreviewAsset(req.params.projectId, 'original', (req.params as Record<string, string>)[0] || 'index.html', req, res);
});
app.get('/preview/:projectId/optimized', (req, res) => {
  servePreviewAsset(req.params.projectId, 'optimized', 'index.html', req, res);
});
app.get('/preview/:projectId/optimized/*', (req, res) => {
  servePreviewAsset(req.params.projectId, 'optimized', (req.params as Record<string, string>)[0] || 'index.html', req, res);
});

async function fetchFullPageOverHttp(
  port: number,
  projectId: string,
  variant: 'original' | 'optimized',
  acceptEncoding: string,
): Promise<{ ttfbMs: number; totalLoadMs: number; wireBytes: number; requestCount: number }> {
  const basePath = `/preview/${projectId}/${variant}/`;
  const htmlUrl = `http://127.0.0.1:${port}${basePath}index.html`;

  const tStart = process.hrtime.bigint();
  const htmlResp = await new Promise<{ ttfbMs: number; wireBytes: number; htmlText: string }>((resolve, reject) => {
    const u = new URL(htmlUrl);
    const req = http.request(
      {
        hostname: u.hostname,
        port: Number(u.port),
        path: u.pathname,
        method: 'GET',
        headers: { 'Accept-Encoding': acceptEncoding },
      },
      (resp) => {
        const ttfbMs = Number((Number(process.hrtime.bigint() - tStart) / 1e6).toFixed(2));
        const chunks: Buffer[] = [];
        resp.on('data', (c: Buffer) => chunks.push(c));
        resp.on('end', () => {
          const wireBuf = Buffer.concat(chunks);
          const enc = String(resp.headers['content-encoding'] || '');
          const decoded =
            enc === 'br'
              ? zlib.brotliDecompressSync(wireBuf).toString('utf8')
              : enc === 'gzip'
                ? zlib.gunzipSync(wireBuf).toString('utf8')
                : wireBuf.toString('utf8');
          resolve({ ttfbMs, wireBytes: wireBuf.length, htmlText: decoded });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });

  // Extract linked stylesheets, scripts, and eager/referenced images
  const assetRefs: string[] = [];
  const hrefRegex = /<(?:link[^>]+href|script[^>]+src|img[^>]+src)\s*=\s*["']([^"']+)["']([^>]*)>/gi;
  let m: RegExpExecArray | null;
  while ((m = hrefRegex.exec(htmlResp.htmlText)) !== null) {
    const fullTag = m[0];
    const ref = m[1].trim();
    if (!ref || ref.startsWith('http://') || ref.startsWith('https://') || ref.startsWith('data:')) continue;
    // Lazy-loaded images in optimized HTML are excluded from initial critical-path fetch
    if (variant === 'optimized' && /^<img/i.test(fullTag) && /\bloading\s*=\s*["']lazy["']/i.test(fullTag)) {
      continue;
    }
    const normalizedRef = ref.startsWith('/') ? `${basePath}${ref.replace(/^\/+/, '')}` : `${basePath}${ref}`;
    if (!assetRefs.includes(normalizedRef)) assetRefs.push(normalizedRef);
  }

  const assetResults = await Promise.all(
    assetRefs.map((assetPath) =>
      rawHttp1Get(`http://127.0.0.1:${port}${assetPath}`, { 'Accept-Encoding': acceptEncoding }),
    ),
  );
  const totalLoadMs = Number((Number(process.hrtime.bigint() - tStart) / 1e6).toFixed(2));
  const totalBytes = htmlResp.wireBytes + assetResults.reduce((acc, a) => acc + a.wireBytes, 0);

  return {
    ttfbMs: htmlResp.ttfbMs,
    totalLoadMs,
    wireBytes: totalBytes,
    requestCount: 1 + assetRefs.length,
  };
}

app.post('/api/projects/:projectId/preview-compare', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const project = getProjectByIdForOwner(req.params.projectId, ownerId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado o sin permisos.' });
    return;
  }
  const rep = runWebOptimizer(project, true);

  const origMeasured = await fetchFullPageOverHttp(activeHttpPort, project.id, 'original', 'identity');
  const optMeasured = await fetchFullPageOverHttp(activeHttpPort, project.id, 'optimized', 'br, gzip');

  // Persist genuine HTTP-measured page load timings into web_report
  rep.originalLoadScoreMs = origMeasured.totalLoadMs;
  rep.optimizedLoadScoreMs = optMeasured.totalLoadMs;
  rep.originalRequestCount = origMeasured.requestCount;
  rep.optimizedRequestCount = optMeasured.requestCount;
  rep.measurementMode = 'http_measured';
  db.prepare('UPDATE projects SET web_report = ?, updated_at = ? WHERE id = ?').run(
    JSON.stringify(rep),
    new Date().toISOString(),
    project.id,
  );

  const savingsPercent =
    origMeasured.wireBytes > 0
      ? Number((((origMeasured.wireBytes - optMeasured.wireBytes) / origMeasured.wireBytes) * 100).toFixed(1))
      : 0;

  const comparison: LivePageComparison = {
    originalUrl: `/preview/${project.id}/original/index.html`,
    optimizedUrl: `/preview/${project.id}/optimized/index.html`,
    originalBytes: origMeasured.wireBytes,
    optimizedBytes: optMeasured.wireBytes,
    originalTtfbMs: origMeasured.ttfbMs,
    optimizedTtfbMs: optMeasured.ttfbMs,
    originalLoadMs: origMeasured.totalLoadMs,
    optimizedLoadMs: optMeasured.totalLoadMs,
    originalRequests: origMeasured.requestCount,
    optimizedRequests: optMeasured.requestCount,
    savingsPercent: Math.max(0, savingsPercent),
  };
  res.json(comparison);
});

app.post('/api/console/exec', requireAdminAuth, async (req, res) => {
  const { projectId, command } = req.body as { projectId?: string; command?: string };
  const cmdRaw = String(command || '').trim();
  const executedAt = new Date().toISOString();
  if (!cmdRaw) {
    res.status(400).json({ error: 'Comando vacío' });
    return;
  }

  const parts = cmdRaw.split(/\s+/);
  const verb = parts[0].toLowerCase();
  const arg = parts.slice(1).join(' ');
  const ownerId = getRequestOwnerId(req)!;
  const project = projectId
    ? getProjectByIdForOwner(projectId, ownerId)
    : getAllProjects(ownerId)[0] ?? null;

  const reply = (ok: boolean, output: string) => {
    const out: ConsoleCommandResult = { command: cmdRaw, ok, output, executedAt };
    res.json(out);
  };

  if (verb === 'help') {
    reply(
      true,
      [
        'Comandos reales disponibles en NOVA CONSOLE:',
        '  status              - Estado de módulos, worker pool y NOVA CACHE',
        '  check               - Verifica runtimes y toolchains instalados',
        '  profile             - Ejecuta 1 ciclo de perfilado real sobre todos los módulos',
        '  analyze             - Ejecuta el analizador determinista (sin IA)',
        '  web-opt             - Ejecuta NOVA WEB OPTIMIZER (WebP + esbuild + Brotli)',
        '  cache-stats         - Muestra estadísticas reales de las 4 capas de caché',
        '  sql-bench           - Ejecuta benchmark SQLite real con/sin índice (8,000 filas)',
        '  scan                - Escanea código y secretos en el workspace activo',
        '  rollback <modulo>   - Revierte instantáneamente un módulo a su código original',
      ].join('\n'),
    );
    return;
  }

  if (verb === 'check') {
    const adapters = probeLanguageAdapters(true);
    reply(
      true,
      adapters
        .map((a) => `${a.name.padEnd(26)} | ${a.available ? 'LISTO' : 'NO INSTALADO'} | ${a.version || a.command}`)
        .join('\n'),
    );
    return;
  }

  if (!project) {
    reply(false, 'No hay proyecto activo seleccionado.');
    return;
  }

  if (verb === 'status') {
    const stats = novaCache.stats();
    const lines = [
      `Proyecto: ${project.name} (${project.id})`,
      `Gobernanza: ${project.governanceMode} | Workers persistentes activos: ${getWorkerPoolSize()} | HTTP/2: ${h2Server?.listening ? `puerto ${activeH2Port}` : 'desactivado'}`,
      `Caché: ${stats.entries} entradas | ${(stats.usedBytes / 1024).toFixed(1)} KB | HitRate ${stats.hitRatePercent}% | Privadas excluidas: ${stats.bypassesPrivacy}`,
      ...project.modules.map((m) => {
        const av = m.versions.find((v) => v.id === m.activeVersionId) ?? m.versions[0];
        return `  - ${m.name}: ${av?.label} (${m.lastAvgMs !== null ? `${m.lastAvgMs.toFixed(2)} ms` : 'sin medir'}) [${m.compatibilityState}]`;
      }),
    ];
    reply(true, lines.join('\n'));
    return;
  }

  if (verb === 'cache-stats') {
    reply(true, JSON.stringify(novaCache.stats(), null, 2));
    return;
  }

  if (verb === 'sql-bench') {
    const b = runSqlIndexBenchmark('measure');
    reply(
      true,
      `Filas reales: ${b.rowCount}\nSin índice: ${b.withoutIndexMs} ms (${b.queryPlanBefore})\nCon índice: ${b.withIndexMs} ms (${b.queryPlanAfter})\nAceleración: ${b.speedupFactor}x`,
    );
    return;
  }

  if (verb === 'scan') {
    const findings = scanProjectSecurity(project);
    reply(
      true,
      findings.length === 0
        ? `Escaneo limpio: 0 vulnerabilidades o secretos expuestos en ${project.name}.`
        : findings.map((f) => `[${f.severity.toUpperCase()}] ${f.filePath}:${f.line} - ${f.rule}`).join('\n'),
    );
    return;
  }

  if (verb === 'web-opt') {
    const rep = runWebOptimizer(project, true);
    reply(
      true,
      `NOVA WEB OPTIMIZER aplicado: ${rep.totalOriginalBytes} B -> ${rep.totalOptimizedBytes} B (-${rep.totalSavingsPercent}%)`,
    );
    return;
  }

  if (verb === 'analyze') {
    const created = generateDeterministicProposals(project);
    reply(true, `Análisis determinista finalizado: ${created.length} nuevas propuestas generadas.`);
    return;
  }

  if (verb === 'profile') {
    const outLines: string[] = [];
    for (const mod of project.modules) {
      const av = mod.versions.find((v) => v.id === mod.activeVersionId) ?? mod.versions[0];
      if (!av) continue;
      const r = await invokeModuleVersion(project.id, mod.id, av, mod.contract.sampleInput);
      db.prepare('UPDATE modules SET last_avg_ms = ?, last_memory_kb = ?, call_count = call_count + 1 WHERE id = ?').run(
        r.computeMs,
        r.memoryKb,
        mod.id,
      );
      outLines.push(`${mod.name} (${av.language}): compute=${r.computeMs}ms, bridge=${r.bridgeMs}ms, rss=${r.memoryKb}KB`);
    }
    reply(true, outLines.join('\n'));
    return;
  }

  if (verb === 'rollback') {
    const targetMod = project.modules.find((m) => m.name === arg || m.id === arg);
    if (!targetMod) {
      reply(false, `Módulo '${arg}' no encontrado. Disponibles: ${project.modules.map((m) => m.name).join(', ')}`);
      return;
    }
    const orig = targetMod.versions.find((v) => v.strategy === 'original') ?? targetMod.versions[0];
    db.prepare(`UPDATE modules SET active_version_id = ?, canary_version_id = NULL, canary_percent = 0 WHERE id = ?`).run(
      orig.id,
      targetMod.id,
    );
    db.prepare('UPDATE module_versions SET status = ?, traffic_percent = 100 WHERE id = ?').run('active', orig.id);
    novaCache.invalidateByTag(targetMod.id);
    addAuditLog({
      projectId: project.id,
      moduleId: targetMod.id,
      actor: 'NOVA CONSOLE',
      action: 'rollback_executed',
      summary: `Rollback desde consola en ${targetMod.name} -> ${orig.label}`,
      details: 'Ejecutado vía terminal integrada.',
      canRollback: false,
    });
    reply(true, `Rollback ejecutado en ${targetMod.name} -> ${orig.label} (100% tráfico).`);
    return;
  }

  reply(false, `Comando no reconocido: '${cmdRaw}'. Escribe 'help' para ver la lista de comandos.`);
});

// ---------------------------------------------------------------------------
// Phase 1–5 Routes: Vault, Audit Chain, GitHub OAuth/App, Autoinstall,
// 8-Platform Kit, Hardened Site Auditor, Benchmark, Security Monitor,
// Automation & Backups/Recovery
// ---------------------------------------------------------------------------

// Periodic TTL sweep for temp audit files (unref keeps tests exiting cleanly)
const auditSweepTimer = setInterval(() => {
  try {
    sweepExpiredAuditTemps();
  } catch {
    // Ignore transient sweep error
  }
}, 5 * 60 * 1000);
auditSweepTimer.unref();

// --- Phase 1: Vault & Hash-Chained Audit Integrity ---
app.get('/api/security/vault-status', requireAdminAuth, (_req, res) => {
  res.json(getVaultStatus());
});

app.get('/api/security/audit-chain/verify', requireAdminAuth, (_req, res) => {
  res.json(verifyAuditChain());
});

// Resolve owner identity strictly from authenticated Admin Bearer OR user's own OAuth session cookie
function resolveGithubOwnerId(req: Request): string | null {
  const adminOwner = getRequestOwnerId(req);
  if (adminOwner) return adminOwner;
  const sessionConn = getActiveConnectionFromSession(req);
  if (sessionConn?.ownerId) return sessionConn.ownerId;
  return null;
}

// --- Phase 2: GitHub OAuth / App Popup Flow & Permission Matrix ---
app.get('/api/oauth/github/status', (req, res) => {
  const cfg = getGithubOAuthConfigStatus();
  const activeSession = getActiveConnectionFromSession(req);
  const ownerId = resolveGithubOwnerId(req);
  const connections = ownerId ? listProviderConnections(ownerId) : [];
  res.json({
    ...cfg,
    permissionMatrix: GITHUB_PERMISSION_MATRIX,
    connected: Boolean(activeSession),
    activeAccount: activeSession
      ? {
          connectionId: activeSession.connectionId,
          accountLogin: activeSession.accountLogin,
          scopes: activeSession.scopes,
        }
      : null,
    connections,
  });
});

app.get('/api/oauth/github/url', (req, res) => {
  try {
    const opsParam = String(req.query.operations || 'read_repos');
    const operations = opsParam
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean) as GithubOperationKey[];
    const includePrivate = req.query.includePrivate === 'true';
    const ownerId = resolveGithubOwnerId(req);
    const { url, nonce, requestedScopes } = createGithubAuthUrl(ownerId, operations, includePrivate);
    setOAuthCookie(res, STATE_COOKIE_NAME, nonce, { maxAgeSec: 600, path: '/auth/callback' });
    res.json({ url, requestedScopes });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

// Admin-only real GitHub App installation discovery & server-side token issuance (never exposes raw token)
app.get('/api/github-app/installations', requireAdminAuth, async (_req, res) => {
  try {
    const installations = await listGithubAppInstallations();
    res.json({ installations });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/github-app/installations/:installationId/token', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const installationId = Number(req.params.installationId);
  try {
    const { permissions, accountLogin } = (req.body || {}) as {
      permissions?: Record<string, 'read' | 'write'>;
      accountLogin?: string;
    };
    const issued = await createGithubAppInstallationToken(installationId, permissions);
    const scopeKeys = Object.entries(issued.permissions).map(([k, v]) => `${k}:${v}`);
    const saved = saveProviderConnection({
      ownerId,
      provider: 'github',
      accountLogin: accountLogin || `app-install-${installationId}`,
      authMode: 'github_app',
      scopes: scopeKeys,
      accessToken: issued.token,
    });
    res.status(201).json({
      connectionId: saved.connectionId,
      expiresAt: issued.expiresAt,
      permissions: issued.permissions,
      repositorySelection: issued.repositorySelection,
      storageMode: saved.storageMode,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

async function handleGithubOAuthCallback(req: Request, res: Response): Promise<void> {
  const cookies = parseCookieHeader(req.headers.cookie);
  const stateParam = typeof req.query.state === 'string' ? req.query.state : undefined;
  const codeParam = typeof req.query.code === 'string' ? req.query.code : undefined;
  const errorParam = typeof req.query.error === 'string' ? req.query.error : undefined;

  clearOAuthCookie(res, STATE_COOKIE_NAME, '/auth/callback');

  if (errorParam) {
    res.status(400).send(renderOAuthCallbackHtml(false, `GitHub canceló la autorización: ${errorParam}`));
    return;
  }

  const pending = consumeGithubOAuthState(stateParam, cookies[STATE_COOKIE_NAME]);
  if (!pending || !codeParam) {
    res.status(400).send(renderOAuthCallbackHtml(false, 'Estado CSRF inválido, expirado o reutilizado.'));
    return;
  }

  try {
    const exchanged = await exchangeGithubOAuthCode(codeParam);
    const ownerId =
      pending.ownerId || (exchanged.accountId ? `gh:${exchanged.accountId}` : `gh:${exchanged.accountLogin}`);
    const saved = saveProviderConnection({
      ownerId,
      provider: 'github',
      accountLogin: exchanged.accountLogin,
      accountAvatarUrl: exchanged.accountAvatarUrl,
      authMode: 'oauth_app',
      scopes: exchanged.grantedScopes.length > 0 ? exchanged.grantedScopes : pending.requestedScopes,
      accessToken: exchanged.accessToken,
    });
    setOAuthCookie(res, SESSION_COOKIE_NAME, saved.sessionId, { maxAgeSec: 7 * 24 * 60 * 60, path: '/' });
    res.send(renderOAuthCallbackHtml(true));
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Fallo al intercambiar código OAuth.';
    res.status(500).send(renderOAuthCallbackHtml(false, msg));
  }
}

app.get('/auth/callback', (req, res) => {
  void handleGithubOAuthCallback(req, res);
});
app.get('/auth/callback/', (req, res) => {
  void handleGithubOAuthCallback(req, res);
});

app.post('/api/oauth/github/revoke/:connectionId', async (req, res) => {
  // Enforce Origin check on cookie-authenticated mutations when Bearer admin is not provided
  const hasAdminBearer = verifyAdminRequest(req).ok;
  if (!hasAdminBearer && !isAllowedRequestOrigin(req.headers.origin)) {
    res.status(403).json({ error: 'Origen no autorizado para revocar sesión.' });
    return;
  }
  const ownerId = resolveGithubOwnerId(req);
  if (!ownerId) {
    res.status(401).json({ error: 'Sesión requerida para revocar una conexión.' });
    return;
  }
  try {
    const result = await revokeProviderConnection(req.params.connectionId, ownerId);
    clearOAuthCookie(res, SESSION_COOKIE_NAME, '/');
    res.json(result);
  } catch (err) {
    res.status(403).json({ error: err instanceof Error ? err.message : 'Sin permisos para revocar esta conexión.' });
  }
});

// --- Phase 3: NOVA UNIVERSAL AUTOINSTALL & 3-Tier Detection ---
app.get('/api/autoinstall/platforms', (_req, res) => {
  res.json({
    capabilities: PLATFORM_CAPABILITY_MATRIX,
    permissionMatrix: GITHUB_PERMISSION_MATRIX,
  });
});

app.get('/api/autoinstall/repos', async (req, res) => {
  const conn = getActiveConnectionFromSession(req);
  if (!conn) {
    res.status(401).json({ error: 'Conecta tu cuenta de GitHub primero.' });
    return;
  }
  try {
    const ghRes = await fetch('https://api.github.com/user/repos?per_page=50&sort=updated', {
      headers: {
        Authorization: `Bearer ${conn.accessToken}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'NOVA-Studio/3.0',
      },
    });
    if (!ghRes.ok) {
      res.status(ghRes.status === 401 ? 401 : 500).json({
        error: `GitHub rechazó listar repositorios (HTTP ${ghRes.status}).`,
      });
      return;
    }
    const repos = (await ghRes.json()) as Array<{
      id: number;
      full_name: string;
      private: boolean;
      default_branch: string;
      html_url: string;
      updated_at: string;
    }>;
    res.json({ repos });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/autoinstall/detect', async (req, res) => {
  const { files, publicUrl, repoFullName } = req.body as {
    files?: string[];
    publicUrl?: string;
    repoFullName?: string;
  };
  try {
    const conn = getActiveConnectionFromSession(req);
    if (repoFullName && conn) {
      const [owner, repo] = repoFullName.split('/');
      if (owner && repo) {
        const inspected = await inspectGithubRepository({
          owner,
          repo,
          accessToken: conn.accessToken,
          publicUrl,
        });
        res.json(inspected);
        return;
      }
    }
    const detection = detectHostingFromEvidence({
      files: Array.isArray(files) ? files : [],
    });
    res.json({ defaultBranch: 'main', isPrivate: false, files: files || [], detection });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/autoinstall/plan', (req, res) => {
  const { mode, repoFullName, files, includeWorkflow, optimizeLevel, templateRepo } = req.body as {
    mode?: 'fork' | 'existing_repo' | 'template_new';
    repoFullName?: string;
    files?: string[];
    includeWorkflow?: boolean;
    optimizeLevel?: 'analyze' | 'safe';
    templateRepo?: string;
  };
  if (!mode || !repoFullName) {
    res.status(400).json({ error: 'Debes indicar modalidad y repositorio.' });
    return;
  }
  const detection = detectHostingFromEvidence({ files: Array.isArray(files) ? files : [] });
  const plan = buildInstallTransparencyPlan({
    mode,
    repoFullName,
    detection,
    includeWorkflow: includeWorkflow !== false,
    optimizeLevel: optimizeLevel === 'analyze' ? 'analyze' : 'safe',
    templateRepo: typeof templateRepo === 'string' && templateRepo.trim() ? templateRepo.trim() : undefined,
  });
  res.json({ detection, plan });
});

app.post('/api/autoinstall/execute', async (req, res) => {
  const hasAdminBearer = verifyAdminRequest(req).ok;
  if (!hasAdminBearer && !isAllowedRequestOrigin(req.headers.origin)) {
    res.status(403).json({ error: 'Origen no autorizado.' });
    return;
  }
  const ownerId = resolveGithubOwnerId(req);
  if (!ownerId) {
    res.status(401).json({ error: 'Inicia sesión o conecta tu cuenta de GitHub antes de ejecutar la instalación.' });
    return;
  }
  const body = req.body as {
    connectionId?: string;
    mode?: 'fork' | 'existing_repo' | 'template_new';
    repoFullName?: string;
    files?: string[];
    includeWorkflow?: boolean;
    optimizeLevel?: 'analyze' | 'safe';
    userConfirmed?: boolean;
    approvedPlanHash?: string;
    idempotencyKey?: string;
    templateRepo?: string;
    newRepoPrivate?: boolean;
  };
  if (!body.userConfirmed) {
    res.status(400).json({ error: 'Debes confirmar explícitamente la ficha de transparencia antes de ejecutar.' });
    return;
  }
  if (!body.approvedPlanHash || typeof body.approvedPlanHash !== 'string') {
    res.status(400).json({ error: 'Falta approvedPlanHash correspondiente a la ficha confirmada.' });
    return;
  }

  let creds: { connectionId: string; ownerId: string; accessToken: string; scopes: string[] } | null = null;
  if (body.connectionId) {
    try {
      const byId = getConnectionTokenById(body.connectionId, ownerId);
      if (!byId) {
        res.status(404).json({ error: 'La conexión GitHub indicada no existe o fue revocada.' });
        return;
      }
      creds = { connectionId: body.connectionId, ownerId, ...byId };
    } catch {
      res.status(403).json({ error: 'No tienes permiso para usar esta conexión GitHub (pertenece a otro usuario).' });
      return;
    }
  } else {
    const active = getActiveConnectionFromSession(req);
    if (active && active.ownerId === ownerId) {
      creds = active;
    }
  }

  if (!creds) {
    res.status(401).json({ error: 'Conecta tu cuenta de GitHub antes de ejecutar la instalación.' });
    return;
  }
  try {
    const detection = detectHostingFromEvidence({ files: Array.isArray(body.files) ? body.files : [] });
    const plan = buildInstallTransparencyPlan({
      mode: body.mode || 'existing_repo',
      repoFullName: body.repoFullName || 'owner/repo',
      detection,
      includeWorkflow: body.includeWorkflow !== false,
      optimizeLevel: body.optimizeLevel === 'analyze' ? 'analyze' : 'safe',
      templateRepo: typeof body.templateRepo === 'string' && body.templateRepo.trim() ? body.templateRepo.trim() : undefined,
    });
    const result = await executeAutoinstallPlan({
      ownerId,
      connectionId: creds.connectionId,
      accessToken: creds.accessToken,
      grantedScopes: creds.scopes,
      plan,
      detection,
      userConfirmed: true,
      approvedPlanHash: body.approvedPlanHash,
      idempotencyKey: body.idempotencyKey,
      newRepoPrivate: Boolean(body.newRepoPrivate),
    });
    res.json(result);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(msg.includes('permisos') ? 403 : 400).json({ error: msg });
  }
});

app.get('/api/autoinstall/installations', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  res.json({
    installations: listManagedInstallations(ownerId),
    operations: listOperationRecords(ownerId),
    connections: listProviderConnections(ownerId),
  });
});

app.post('/api/autoinstall/installations/:id/check-update', requireAdminAuth, (req, res) => {
  try {
    const ownerId = getRequestOwnerId(req)!;
    const { currentFiles, targetVersion } = req.body as {
      currentFiles?: Record<string, string>;
      targetVersion?: string;
    };
    res.json(
      checkUpdateCompatibilityAndDrift({
        installationId: req.params.id,
        ownerId,
        currentRepoFileContents: currentFiles || {},
        targetVersion,
      }),
    );
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/autoinstall/installations/:id/apply-update', requireAdminAuth, (req, res) => {
  try {
    const ownerId = getRequestOwnerId(req)!;
    const { toVersion, previousFiles, newHashes, compatibilityReport } = req.body as {
      toVersion: string;
      previousFiles: Record<string, string>;
      newHashes: Record<string, string>;
      compatibilityReport?: Record<string, unknown>;
    };
    res.json(
      createUpdateSnapshotAndApply({
        installationId: req.params.id,
        ownerId,
        toVersion: toVersion || '3.1.0',
        previousFiles: previousFiles || {},
        newHashes: newHashes || {},
        compatibilityReport: compatibilityReport || {},
      }),
    );
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/autoinstall/snapshots/:snapshotId/rollback', requireAdminAuth, (req, res) => {
  try {
    const ownerId = getRequestOwnerId(req)!;
    res.json(rollbackInstallationSnapshot(req.params.snapshotId, ownerId));
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

// --- Phase 4: 8-Platform Kit & Hardened External Static Site Auditor ---
app.get('/api/platforms/bundles', (req, res) => {
  const stack = (typeof req.query.stack === 'string' ? req.query.stack : 'vite_react') as Parameters<
    typeof generatePlatformBundle
  >[1] extends { stack?: infer S }
    ? S
    : 'vite_react';
  const projectName = typeof req.query.name === 'string' ? req.query.name : 'nova-app';
  const single = typeof req.query.platform === 'string' ? req.query.platform : '';
  if (single) {
    try {
      res.json(generatePlatformBundle(single as Parameters<typeof generatePlatformBundle>[0], { projectName, stack }));
      return;
    } catch {
      res.status(400).json({ error: 'Plataforma inválida.' });
      return;
    }
  }
  res.json({
    capabilities: PLATFORM_CAPABILITY_MATRIX,
    bundles: generateAllPlatformBundles({ projectName, stack }),
  });
});

// Scoped CORS for standalone NOVA Portal (GitHub Pages / configured NOVA_PORTAL_ORIGINS, never credentials + wildcard)
function isAllowedPortalOrigin(origin: string | undefined): boolean {
  if (!origin) return false;
  if (isAllowedRequestOrigin(origin)) return true;
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  const extraOrigins = (process.env.NOVA_PORTAL_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (extraOrigins.includes(parsed.origin)) return true;
  if (parsed.protocol === 'https:' && parsed.hostname.endsWith('.github.io')) return true;
  return false;
}

app.use('/api/public-audit', (req, res, next) => {
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
  if (origin && isAllowedPortalOrigin(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Max-Age', '600');
  }
  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }
  next();
});

app.post('/api/public-audit/site', async (req, res) => {
  const rl = checkRateLimit(`site_audit:${req.ip || 'local'}`, 20);
  if (!rl.allowed) {
    res.status(429).json({ error: 'Demasiadas auditorías seguidas. Espera un momento.' });
    return;
  }
  const { url, level } = req.body as { url?: string; level?: 'analyze' | 'safe' | 'advanced' };
  if (!url || typeof url !== 'string') {
    res.status(400).json({ error: 'Proporciona una URL válida (https://...).' });
    return;
  }
  try {
    const result = await runExternalSiteAudit({
      url: url.trim(),
      level: level === 'analyze' || level === 'advanced' ? level : 'safe',
      ownerId: getRequestOwnerId(req) || 'public-audit',
    });
    res.json({ ...result, limits: AUDIT_LIMITS });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.get('/api/public-audit/download/:token', (req, res) => {
  const resolved = resolveAuditZipDownload(req.params.token);
  if (!resolved) {
    res.status(404).json({ error: 'El paquete ZIP expiró o el enlace no es válido (TTL 15 min).' });
    return;
  }
  res.download(resolved.filePath, `nova-optimized-${resolved.auditId}.zip`);
});

// --- Phase 5: Benchmark, Security Monitor, Automation, Backups & Recovery ---
app.get('/api/benchmarks', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  res.json({ runs: listBenchmarkRuns(ownerId) });
});

app.post('/api/benchmarks/run', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const { label, phase, projectId, samples, target } = req.body as {
    label?: string;
    phase?: 'before' | 'after' | 'snapshot';
    projectId?: string;
    samples?: number;
    target?: 'overview' | 'project_module' | 'preview_original' | 'preview_optimized';
  };
  const sampleCount = Math.min(50, Math.max(5, Number.isFinite(Number(samples)) ? Math.round(Number(samples)) : 15));
  const selectedTarget = target || 'overview';
  let targetPath = '/api/overview';
  let defaultLabel = `HTTP/1.1 real (/api/overview · ${sampleCount} muestras)`;
  const authHeader = req.headers.authorization;

  if (selectedTarget !== 'overview') {
    const ownedProject = projectId ? getProjectByIdForOwner(projectId, ownerId) : getAllProjects(ownerId)[0];
    if (!ownedProject) {
      res.status(404).json({ error: 'Proyecto no encontrado o sin permisos para benchmark.' });
      return;
    }
    if (selectedTarget === 'project_module') {
      const mod = ownedProject.modules[0];
      if (!mod) {
        res.status(400).json({ error: 'El proyecto no tiene módulos para medir.' });
        return;
      }
      targetPath = `/api/projects/${ownedProject.id}/invoke/${mod.id}`;
      defaultLabel = `Módulo ${mod.name} (${sampleCount} muestras)`;
    } else if (selectedTarget === 'preview_original') {
      targetPath = `/preview/${ownedProject.id}/original/index.html`;
      defaultLabel = `Preview original (${ownedProject.name} · ${sampleCount} muestras)`;
    } else {
      targetPath = `/preview/${ownedProject.id}/optimized/index.html`;
      defaultLabel = `Preview optimizado (${ownedProject.name} · ${sampleCount} muestras)`;
    }
  }

  const targetUrl = `http://127.0.0.1:${activeHttpPort}${targetPath}`;
  const latencies: number[] = [];
  let rawBytes = 0;
  let wireBytes = 0;
  let encoding = 'identity';

  for (let i = 0; i < sampleCount; i++) {
    const t0 = process.hrtime.bigint();
    const hdrs: Record<string, string> = {
      'Accept-Encoding': selectedTarget === 'preview_original' ? 'identity' : 'br, gzip',
    };
    if (authHeader && selectedTarget !== 'overview') hdrs.Authorization = String(authHeader);
    const r = await fetch(targetUrl, { headers: hdrs });
    const buf = Buffer.from(await r.arrayBuffer());
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    latencies.push(Number(ms.toFixed(2)));
    rawBytes = Number(r.headers.get('x-nova-raw-bytes') || buf.length);
    wireBytes = Number(r.headers.get('x-nova-wire-bytes') || buf.length);
    encoding = r.headers.get('content-encoding') || 'identity';
  }

  const run = recordMeasuredBenchmarkRun({
    ownerId,
    projectId: projectId ?? null,
    label: label || defaultLabel,
    phase: phase || 'snapshot',
    protocol: 'HTTP/1.1',
    encoding,
    rawBytes,
    wireBytes,
    latenciesMs: latencies,
  });
  res.json(run);
});

app.get('/api/security-monitor', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  res.json(buildSecurityMonitorSnapshot(ownerId));
});

app.post('/api/security-monitor/scan-text', requireAdminAuth, (req, res) => {
  const { content } = req.body as { content?: string };
  res.json({ findings: scanTextForSecrets(String(content || '')) });
});

app.get('/api/automation/tasks', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  res.json({ tasks: listAutomationTasks(ownerId) });
});

app.post('/api/automation/tasks/:taskId/toggle', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const { enabled } = req.body as { enabled?: boolean };
  res.json({ tasks: toggleAutomationTask(req.params.taskId, Boolean(enabled), ownerId) });
});

app.post('/api/automation/tasks/:taskId/run', requireAdminAuth, async (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  try {
    res.json(await executeAutomationTask(req.params.taskId, ownerId));
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.get('/api/backups', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  res.json({ backups: listSystemBackups(ownerId) });
});

app.post('/api/backups/create', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  const { label } = req.body as { label?: string };
  res.json(createSystemBackup(label || 'Respaldo manual NOVA', ownerId));
});

app.post('/api/backups/:backupId/verify-recovery', requireAdminAuth, (req, res) => {
  const ownerId = getRequestOwnerId(req)!;
  try {
    res.json(verifyBackupRecovery(req.params.backupId, ownerId));
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

// Structured Global JSON Error Handler (prevents stack trace leakage)
app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  const status = typeof (err as { status?: number })?.status === 'number' ? (err as { status: number }).status : 500;
  const message =
    status < 500 && err instanceof Error
      ? err.message
      : 'Error interno procesando la solicitud.';
  if (!res.headersSent) {
    res.status(status).json({ error: message });
  }
});

// ---------------------------------------------------------------------------
// Real HTTP/2 Secure Server Companion (ALPN h2 + Brotli + NOVA CACHE)
// ---------------------------------------------------------------------------

function ensureLocalhostCert(): { key: Buffer; cert: Buffer } | null {
  const certDir = path.join(NOVA_DATA_DIR, 'certs');
  fs.mkdirSync(certDir, { recursive: true });
  const keyPath = path.join(certDir, 'localhost-key.pem');
  const certPath = path.join(certDir, 'localhost-cert.pem');
  if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
    try {
      execFileSync(
        'openssl',
        [
          'req',
          '-x509',
          '-newkey',
          'ec',
          '-pkeyopt',
          'ec_paramgen_curve:prime256v1',
          '-nodes',
          '-keyout',
          keyPath,
          '-out',
          certPath,
          '-days',
          '30',
          '-subj',
          '/CN=127.0.0.1',
        ],
        { stdio: 'ignore', timeout: 6000 },
      );
    } catch {
      return null;
    }
  }
  return {
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
  };
}

export async function startHttp2Companion(preferredPort = PORT + 1): Promise<number | null> {
  const tlsCreds = ensureLocalhostCert();
  if (!tlsCreds) return null;

  const server = http2.createSecureServer({
    key: tlsCreds.key,
    cert: tlsCreds.cert,
    allowHTTP1: true,
  });

  server.on('session', (sess) => {
    activeH2Sessions.add(sess);
    sess.on('close', () => activeH2Sessions.delete(sess));
  });

  server.on('request', async (req, res) => {
    const reqUrl = new URL(req.url || '/', 'https://127.0.0.1');
    const pathname = reqUrl.pathname;

    // 1. /api/projects/:projectId/invoke/:moduleId
    const invokeMatch = /^\/api\/projects\/([^/]+)\/invoke\/([^/]+)$/.exec(pathname);
    if (invokeMatch) {
      const targetProjId = decodeURIComponent(invokeMatch[1]);
      const access = canAccessProjectPubliclyOrAsOwner(targetProjId, req.headers);
      if (!access.allowed) {
        res.writeHead(access.status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: access.error }));
        return;
      }
      let bodyObj: Record<string, unknown> | undefined;
      if (req.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const ch of req) chunks.push(ch as Buffer);
        const txt = Buffer.concat(chunks).toString('utf8');
        if (txt) {
          try {
            bodyObj = JSON.parse(txt) as Record<string, unknown>;
          } catch {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'JSON inválido' }));
            return;
          }
        }
      }

      const result = await executeModuleRequest({
        projectId: targetProjId,
        moduleId: decodeURIComponent(invokeMatch[2]),
        method: req.method || 'GET',
        headers: req.headers,
        body: bodyObj,
        endpointUrl: pathname,
        protocol: `h${req.httpVersion}`,
      });

      const rawBuf = Buffer.from(JSON.stringify(result.body), 'utf8');
      const acceptEnc = String(req.headers['accept-encoding'] || '');
      const hdrs: Record<string, string> = {
        'Content-Type': 'application/json; charset=utf-8',
        Vary: 'Accept-Encoding',
        'X-Nova-Raw-Bytes': String(rawBuf.length),
        ...result.headers,
      };
      let outBuf = rawBuf;
      if (result.allowCompression && rawBuf.length >= 128) {
        if (/\bbr\b/i.test(acceptEnc)) {
          outBuf = zlib.brotliCompressSync(rawBuf, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } });
          hdrs['Content-Encoding'] = 'br';
        } else if (/\bgzip\b/i.test(acceptEnc)) {
          outBuf = zlib.gzipSync(rawBuf, { level: 6 });
          hdrs['Content-Encoding'] = 'gzip';
        }
      }
      hdrs['X-Nova-Wire-Bytes'] = String(outBuf.length);
      res.writeHead(result.status, hdrs);
      res.end(outBuf);
      return;
    }

    // 2. /preview/:projectId/:variant/*
    const prevMatch = /^\/preview\/([^/]+)\/(original|optimized)(?:\/(.*))?$/.exec(pathname);
    if (prevMatch) {
      const targetProjId = decodeURIComponent(prevMatch[1]);
      const access = canAccessProjectPubliclyOrAsOwner(targetProjId, req.headers);
      if (!access.allowed) {
        res.writeHead(access.status, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(access.error || 'Acceso denegado');
        return;
      }
      const payload = resolvePreviewPayload(
        targetProjId,
        prevMatch[2] as 'original' | 'optimized',
        prevMatch[3] || 'index.html',
        String(req.headers['accept-encoding'] || ''),
      );
      res.writeHead(payload.status, payload.headers);
      res.end(payload.body);
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Ruta HTTP/2 no encontrada' }));
  });

  return new Promise((resolve) => {
    server.once('error', () => {
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        const bound = typeof addr === 'object' && addr ? addr.port : null;
        h2Server = server;
        activeH2Port = bound;
        resolve(bound);
      });
    });
    server.listen(preferredPort, '127.0.0.1', () => {
      const addr = server.address();
      const bound = typeof addr === 'object' && addr ? addr.port : preferredPort;
      h2Server = server;
      activeH2Port = bound;
      resolve(bound);
    });
  });
}

export function setRuntimeHttpPort(port: number): void {
  activeHttpPort = port;
}

export async function stopHttp2Companion(): Promise<void> {
  for (const sess of activeH2Sessions) {
    try {
      sess.destroy();
    } catch {
      // Ignore already closed session
    }
  }
  activeH2Sessions.clear();
  if (!h2Server) return;
  const s = h2Server;
  h2Server = null;
  activeH2Port = null;
  await new Promise<void>((resolve) => s.close(() => resolve()));
}

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  await startHttp2Companion(PORT + 1);

  const server = app.listen(PORT, '0.0.0.0', () => {
    activeHttpPort = PORT;
    console.log(
      `NOVA + NOVA TURBO escuchando en http://0.0.0.0:${PORT}${activeH2Port ? ` (HTTP/2 h2 en https://127.0.0.1:${activeH2Port})` : ''}`,
    );
  });
  return server;
}

const isMainEntry =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainEntry) {
  void startServer();
}
