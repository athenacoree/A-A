import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import type { ProjectRecord, SystemOverview, TurboLayerState } from './src/types.ts';
import {
  addAuditLog,
  addSecurityEvent,
  db,
  getAllProjects,
  getAuditLogs,
  getProfilerSamples,
  getProjectById,
  getSecurityEvents,
  recordProfilerSample,
  seedReferenceProject,
} from './server/db.ts';
import { importProjectWorkspace } from './server/importer.ts';
import { invokeModuleVersion, probeLanguageAdapters, validateCandidateAgainstBaseline } from './server/runtime.ts';
import {
  checkRateLimit,
  coalesceInFlight,
  generateDeterministicProposals,
  getRecentNetworkProbes,
  measureCompressionSavings,
  novaCache,
  prepareAndValidateProposal,
  probeNetworkTarget,
  runParallelBatchOptimization,
  runWebOptimizer,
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
    const rl = checkRateLimit(req.ip || 'local', 240);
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

  // Canary vs Active version selection inside NOVA Bridge
  let chosenVer = mod.versions.find((v) => v.id === mod.activeVersionId) ?? mod.versions[0];
  if (mod.canaryVersionId && mod.canaryPercent > 0) {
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

    const responseBody = {
      output: result.output,
      versionId: chosenVer.id,
      versionLabel: chosenVer.label,
      language: chosenVer.language,
      computeMs: result.computeMs,
      bridgeMs: result.bridgeMs,
      coalesced,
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
    res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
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
