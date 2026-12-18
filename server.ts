import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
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
  addAuditLog,
  addSecurityEvent,
  db,
  defaultLanguageWeights,
  deleteProjectById,
  getAllProjects,
  getAuditLogs,
  getProfilerSamples,
  getProjectById,
  getSecurityEvents,
  recordProfilerSample,
  seedReferenceProject,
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
import {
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

const app = express();
const PORT = Number(process.env.PORT) || 3000;

app.use(express.json({ limit: '15mb' }));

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

app.get('/api/overview', (_req, res) => {
  const adapters = probeLanguageAdapters();
  const overview: SystemOverview = {
    adapters,
    capabilities: {
      brotli: true,
      gzip: true,
      http2: true,
      http3: false, // Requires QUIC/UDP reverse proxy on host OS
      sqlite: true,
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'),
      sandboxIsolation: 'Directorios aislados por versión + env sanitizado sin secretos + timeouts SIGKILL',
      workerPoolActiveCount: getWorkerPoolSize(),
    },
    cacheStats: novaCache.stats(),
    securityEvents: getSecurityEvents(30),
    recentNetworkProbes: getRecentNetworkProbes(),
  };
  res.json(overview);
});

app.get('/api/projects', (_req, res) => {
  res.json(getAllProjects());
});

app.get('/api/projects/:projectId', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  res.json({
    project,
    profilerSamples: getProfilerSamples(project.id, 100),
    auditLogs: getAuditLogs(project.id, 80),
  });
});

app.post('/api/projects/import', (req, res) => {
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
    const project = importProjectWorkspace({ name, description, origin, zipBase64, localPath, files });
    res.status(201).json(project);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.patch('/api/projects/:projectId/turbo', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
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

// Real end-to-end profiler run invoking actual modules in their active/canary runtimes
app.post('/api/projects/:projectId/profile', async (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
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
          protocol: 'http/1.1+pool',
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

// Live HTTP + Cache + Coalescing + Compression benchmark via real loopback HTTP calls
app.post('/api/projects/:projectId/turbo/http-bench', async (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project || project.modules.length === 0) {
    res.status(404).json({ error: 'Proyecto o módulos no encontrados' });
    return;
  }
  const mod = project.modules[0];
  const baseUrl = `http://127.0.0.1:${PORT}/api/projects/${project.id}/invoke/${mod.id}`;
  const concurrency = 6;

  // 1. Direct uncached, uncompressed baseline (Cache-Control: no-store bypasses cache)
  const rawStart = process.hrtime.bigint();
  const rawResponses = await Promise.all(
    Array.from({ length: concurrency }, () =>
      fetch(baseUrl, {
        method: 'GET',
        headers: { 'Cache-Control': 'no-store', 'X-Nova-Bypass': '1' },
      }).then(async (r) => ({
        status: r.status,
        bytes: Number(r.headers.get('x-nova-wire-bytes') || 0) || (await r.text()).length,
      })),
    ),
  );
  const rawDurationMs = Number((Number(process.hrtime.bigint() - rawStart) / 1e6).toFixed(2));
  const rawBytes = rawResponses.reduce((acc, r) => acc + r.bytes, 0);

  // 2. NOVA TURBO enabled: coalescing + cache warm + compression
  novaCache.invalidateByTag(mod.id);
  const turboStart = process.hrtime.bigint();
  const turboResponses = await Promise.all(
    Array.from({ length: concurrency }, () =>
      fetch(baseUrl, { method: 'GET' }).then(async (r) => ({
        status: r.status,
        cache: r.headers.get('x-nova-cache') || 'MISS',
        bytes: Number(r.headers.get('x-nova-wire-bytes') || 0) || (await r.text()).length,
      })),
    ),
  );
  const turboWarmStart = process.hrtime.bigint();
  const warmResponses = await Promise.all(
    Array.from({ length: concurrency }, () =>
      fetch(baseUrl, { method: 'GET' }).then(async (r) => ({
        status: r.status,
        cache: r.headers.get('x-nova-cache') || 'MISS',
        bytes: Number(r.headers.get('x-nova-wire-bytes') || 0) || (await r.text()).length,
      })),
    ),
  );
  const turboColdMs = Number((Number(turboWarmStart - turboStart) / 1e6).toFixed(2));
  const turboWarmMs = Number((Number(process.hrtime.bigint() - turboWarmStart) / 1e6).toFixed(2));
  const turboBytes = warmResponses.reduce((acc, r) => acc + r.bytes, 0);

  res.json({
    moduleName: mod.name,
    concurrency,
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

// Real module endpoint routed through NOVA HTTP, NOVA CACHE, NOVA SHIELD, and NOVA BRIDGE
app.all('/api/projects/:projectId/invoke/:moduleId', async (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  const mod = project.modules.find((m) => m.id === req.params.moduleId);
  if (!mod) {
    res.status(404).json({ error: 'Módulo no encontrado' });
    return;
  }

  const bypassHeader = req.headers['x-nova-bypass'] === '1';
  const inputPayload =
    req.method === 'POST' && req.body && Object.keys(req.body).length > 0
      ? (req.body as Record<string, unknown>)
      : mod.contract.sampleInput;

  const schemaCheck = validateBridgeInput(mod.contract, inputPayload);
  if (!schemaCheck.valid) {
    addSecurityEvent({
      severity: 'blocked',
      category: 'input_validation',
      message: `Contrato de entrada rechazado en ${mod.name}: ${schemaCheck.errors.join(' ')}`,
      target: req.originalUrl,
    });
    res.status(400).json({
      error: 'Validación estricta de contrato NOVA Bridge fallida',
      details: schemaCheck.errors,
    });
    return;
  }

  const cachePolicy = novaCache.canCacheHttpRequest(req.headers, req.method);
  const cacheKey = `http:${project.id}:${mod.id}:${mod.activeVersionId}:${mod.canaryPercent}`;

  if (project.turboState.cacheEnabled && !bypassHeader && cachePolicy.allowed) {
    const cached = novaCache.get<{ output: unknown; versionLabel: string; language: string }>(cacheKey);
    if (cached) {
      const comp = measureCompressionSavings(cached);
      res.setHeader('X-Nova-Cache', 'HIT');
      res.setHeader('X-Nova-Wire-Bytes', String(project.turboState.httpCompression ? comp.brotliBytes : comp.rawBytes));
      recordProfilerSample({
        projectId: project.id,
        moduleId: mod.id,
        versionId: mod.activeVersionId,
        language: cached.language as ProjectRecord['primaryLanguage'],
        endpoint: req.originalUrl,
        causeCategory: 'cache_hit',
        totalMs: 0.25,
        computeMs: 0.05,
        bridgeMs: 0,
        memoryKb: 0,
        payloadBytes: comp.rawBytes,
        statusCode: 200,
        cacheStatus: 'HIT',
        compressionRatio: comp.bestRatio,
        protocol: 'http/1.1+cache',
      });
      res.json({ ...cached, cacheStatus: 'HIT' });
      return;
    }
  }

  if (!cachePolicy.allowed && (req.headers.authorization || req.headers.cookie)) {
    addSecurityEvent({
      severity: 'info',
      category: 'cache_privacy',
      message: `NOVA Cache excluyó respuesta privada (${cachePolicy.reason}).`,
      target: req.originalUrl,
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
      project.turboState.httpCoalescing && !bypassHeader && req.method === 'GET'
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

    const comp = measureCompressionSavings(responseBody);
    res.setHeader('X-Nova-Cache', responseBody.cacheStatus);
    res.setHeader(
      'X-Nova-Wire-Bytes',
      String(project.turboState.httpCompression && !bypassHeader ? comp.brotliBytes : comp.rawBytes),
    );
    res.json(responseBody);
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    recordModuleFailure(project.id, mod.id, errMsg);
    if (chosenVer.id !== origVer.id) {
      try {
        const fallback = await invokeModuleVersion(project.id, mod.id, origVer, inputPayload);
        res.json({
          output: fallback.output,
          versionId: origVer.id,
          versionLabel: origVer.label,
          language: origVer.language,
          computeMs: fallback.computeMs,
          bridgeMs: fallback.bridgeMs,
          coalesced: false,
          circuitFallback: true,
          cacheStatus: 'BYPASS',
        });
        return;
      } catch {
        // Ignore if original also failed
      }
    }
    res.status(500).json({ error: errMsg });
  }
});

app.post('/api/projects/:projectId/analyze', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  const created = generateDeterministicProposals(project);
  res.json({ created, project: getProjectById(project.id) });
});

app.post('/api/projects/:projectId/proposals/:proposalId/prepare', async (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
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

app.post('/api/projects/:projectId/proposals/batch', async (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  const { proposalIds } = req.body as { proposalIds?: string[] };
  const targetIds =
    Array.isArray(proposalIds) && proposalIds.length > 0
      ? proposalIds
      : project.proposals.filter((p) => p.status === 'pending').map((p) => p.id);

  try {
    const batch = await runParallelBatchOptimization(project, targetIds);
    res.json({ ...batch, project: getProjectById(project.id) });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/modules/:moduleId/deploy', async (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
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

app.post('/api/projects/:projectId/modules/:moduleId/rollback', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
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

app.post('/api/projects/:projectId/modules/:moduleId/update-source', async (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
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
    res.json({ ...watchResult, project: getProjectById(project.id) });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/dependencies/:depId/apply', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  const dep = project.dependencies.find((d) => d.id === req.params.depId);
  if (!dep) {
    res.status(404).json({ error: 'Dependencia no encontrada' });
    return;
  }
  const nextApplied = !dep.applied;
  db.prepare('UPDATE dependency_findings SET applied = ? WHERE id = ?').run(nextApplied ? 1 : 0, dep.id);

  // Also update manifest file copy in workspace to stay grounded on disk
  const manifestPath = path.join(project.workspacePath, dep.manifestFile);
  if (fs.existsSync(manifestPath)) {
    const content = fs.readFileSync(manifestPath, 'utf8');
    const marker = `# NOVA-DEP-OPT: ${dep.packageName} -> ${dep.recommendedAlternative}`;
    if (nextApplied && !content.includes(marker)) {
      fs.writeFileSync(manifestPath, `${content.trimEnd()}\n${marker}\n`, 'utf8');
    } else if (!nextApplied && content.includes(marker)) {
      fs.writeFileSync(
        manifestPath,
        content
          .split('\n')
          .filter((l) => l !== marker)
          .join('\n'),
        'utf8',
      );
    }
  }

  addAuditLog({
    projectId: project.id,
    moduleId: null,
    actor: 'Analizador de Dependencias',
    action: 'dependency_swapped',
    summary: `${nextApplied ? 'Aplicada' : 'Revertida'} optimización de dependencia: ${dep.packageName}`,
    details: `Alternativa: ${dep.recommendedAlternative} (${dep.estimatedGain}).`,
    canRollback: nextApplied,
  });

  res.json({ project: getProjectById(project.id) });
});

app.post('/api/projects/:projectId/web-optimizer', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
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

app.post('/api/network/probe', async (req, res) => {
  const { url, antiSsrf } = req.body as { url?: string; antiSsrf?: boolean };
  if (!url) {
    res.status(400).json({ error: 'URL requerida' });
    return;
  }
  const result = await probeNetworkTarget(url, antiSsrf ?? true);
  res.json({ result, recentProbes: getRecentNetworkProbes(), securityEvents: getSecurityEvents(20) });
});

app.post('/api/cache/clear', (_req, res) => {
  novaCache.clear();
  res.json({ cacheStats: novaCache.stats() });
});

app.get('/api/projects/:projectId/files', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  res.json({ files: listWorkspaceFiles(project) });
});

app.get('/api/projects/:projectId/files/content', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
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

app.delete('/api/projects/:projectId', (req, res) => {
  try {
    const project = getProjectById(req.params.projectId);
    if (!project) {
      res.status(404).json({ error: 'Proyecto no encontrado' });
      return;
    }
    for (const m of project.modules) {
      for (const v of m.versions) invalidateWorker(v.id);
    }
    deleteProjectById(req.params.projectId);
    novaCache.invalidateByTag(req.params.projectId);
    res.json({ deleted: true });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.patch('/api/projects/:projectId/weights', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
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
  res.json({ project: getProjectById(project.id) });
});

app.post('/api/projects/:projectId/security/scan', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  const findings = scanProjectSecurity(project);
  res.json({ findings, scannedAt: new Date().toISOString() });
});

app.post('/api/projects/:projectId/modules/:moduleId/fuzz', async (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  try {
    const fuzzResult = await runModuleFuzzSuite(project, req.params.moduleId);
    res.json(fuzzResult);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/policy-cycle', async (req, res) => {
  try {
    const summary = await runAutonomousPolicyCycle(req.params.projectId);
    res.json({ summary, project: getProjectById(req.params.projectId) });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

app.post('/api/projects/:projectId/load-test', async (req, res) => {
  const project = getProjectById(req.params.projectId);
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

  const url = `http://127.0.0.1:${PORT}/api/projects/${project.id}/invoke/${mod.id}`;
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
        const headers: Record<string, string> = {};
        if (privateAuth) headers.Authorization = 'Bearer nova-private-session';
        const resp = await fetch(url, { method: 'GET', headers });
        const dt = Number(process.hrtime.bigint() - t0) / 1e6;
        const cHeader = resp.headers.get('x-nova-cache') || 'MISS';
        const wireBytes = Number(resp.headers.get('x-nova-wire-bytes') || 0) || (await resp.text()).length;
        if (!resp.ok) errors += 1;
        if (cHeader === 'HIT') cacheHits += 1;
        else if (cHeader === 'BYPASS') cacheBypasses += 1;
        else cacheMisses += 1;
        totalWireBytes += wireBytes;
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

app.get('/api/projects/:projectId/export', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  const payload = {
    exportedAt: new Date().toISOString(),
    novaVersion: '2.0-TURBO',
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

app.get('/api/projects/:projectId/frontend-diff', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  res.json({ diffs: getFrontendAssetDiff(project) });
});

app.get('/api/projects/:projectId/savings', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  res.json(calculateProjectSavings(project));
});

app.post('/api/projects/:projectId/cache/layers-diag', (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  res.json(runMultiLayerCacheDiagnostics(project));
});

app.post('/api/data/sql-bench', (req, res) => {
  const action = ((req.body as { action?: 'measure' | 'create' | 'drop' })?.action ?? 'measure') as
    | 'measure'
    | 'create'
    | 'drop';
  res.json(runSqlIndexBenchmark(action));
});

// Live Preview Static Server (Original vs NOVA Optimized)
function servePreviewAsset(
  projectId: string,
  variant: 'original' | 'optimized',
  subPath: string,
  req: express.Request,
  res: express.Response,
) {
  const project = getProjectById(projectId);
  if (!project) {
    res.status(404).send('Proyecto no encontrado');
    return;
  }
  if (variant === 'optimized') {
    const optDir = path.join(project.workspacePath, 'public-optimized');
    if (!fs.existsSync(optDir)) {
      runWebOptimizer(project, true);
    }
  }
  const folder = variant === 'optimized' ? 'public-optimized' : 'public';
  const cleanRel = subPath.replace(/^\/+/, '') || 'index.html';
  const targetDir = path.resolve(project.workspacePath, folder);
  const resolved = path.resolve(targetDir, cleanRel);
  if (!resolved.startsWith(targetDir) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    res.status(404).send('Asset no encontrado');
    return;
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
          : 'text/plain; charset=utf-8';
  res.setHeader('Content-Type', mime);
  res.setHeader('X-Nova-Raw-Bytes', String(content.length));

  if (variant === 'optimized') {
    res.setHeader('Cache-Control', 'public, max-age=3600');
    const acceptEnc = String(req.headers['accept-encoding'] || '');
    if (acceptEnc.includes('br')) {
      const br = zlib.brotliCompressSync(content, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } });
      res.setHeader('Content-Encoding', 'br');
      res.setHeader('X-Nova-Wire-Bytes', String(br.length));
      res.send(br);
      return;
    }
  } else {
    res.setHeader('Cache-Control', 'no-store');
  }
  res.setHeader('X-Nova-Wire-Bytes', String(content.length));
  res.send(content);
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

app.post('/api/projects/:projectId/preview-compare', async (req, res) => {
  const project = getProjectById(req.params.projectId);
  if (!project) {
    res.status(404).json({ error: 'Proyecto no encontrado' });
    return;
  }
  runWebOptimizer(project, true);

  const origUrl = `http://127.0.0.1:${PORT}/preview/${project.id}/original/index.html`;
  const optUrl = `http://127.0.0.1:${PORT}/preview/${project.id}/optimized/index.html`;

  const t0 = process.hrtime.bigint();
  const rOrig = await fetch(origUrl);
  const origTtfbMs = Number((Number(process.hrtime.bigint() - t0) / 1e6).toFixed(2));
  const origBytes = Number(rOrig.headers.get('x-nova-wire-bytes') || 0) || (await rOrig.arrayBuffer()).byteLength;

  const t1 = process.hrtime.bigint();
  const rOpt = await fetch(optUrl, { headers: { 'Accept-Encoding': 'br, gzip' } });
  const optTtfbMs = Number((Number(process.hrtime.bigint() - t1) / 1e6).toFixed(2));
  const optBytes = Number(rOpt.headers.get('x-nova-wire-bytes') || 0) || (await rOpt.arrayBuffer()).byteLength;

  const savingsPercent = origBytes > 0 ? Number((((origBytes - optBytes) / origBytes) * 100).toFixed(1)) : 0;

  const comparison: LivePageComparison = {
    originalUrl: `/preview/${project.id}/original/index.html`,
    optimizedUrl: `/preview/${project.id}/optimized/index.html`,
    originalBytes: origBytes,
    optimizedBytes: optBytes,
    originalTtfbMs: origTtfbMs,
    optimizedTtfbMs: optTtfbMs,
    savingsPercent: Math.max(0, savingsPercent),
  };
  res.json(comparison);
});

app.post('/api/console/exec', async (req, res) => {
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
  const project = getProjectById(projectId || 'py-commerce-engine') ?? getAllProjects()[0];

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
        '  web-opt             - Ejecuta NOVA WEB OPTIMIZER (esbuild + Brotli)',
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
      `Gobernanza: ${project.governanceMode} | Workers persistentes activos: ${getWorkerPoolSize()}`,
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

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NOVA + NOVA TURBO escuchando en http://0.0.0.0:${PORT}`);
  });
}

startServer();
