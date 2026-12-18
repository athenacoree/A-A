import React, { useState } from 'react';
import {
  Activity,
  ArrowRight,
  Cpu,
  Database,
  FileCode2,
  Globe,
  HardDrive,
  Play,
  RotateCcw,
  ShieldCheck,
  Trash2,
  Zap,
} from 'lucide-react';
import type {
  AuditEntry,
  NetworkProbeResult,
  ProfilerSample,
  ProjectRecord,
  SystemOverview,
  TurboLayerState,
} from '../types.ts';

interface HttpBenchResult {
  moduleName: string;
  concurrency: number;
  baselineTotalMs: number;
  baselineBytes: number;
  turboCoalescedMs: number;
  turboCachedMs: number;
  turboBytes: number;
  speedupFactor: number;
  firstWaveCacheStatuses: string[];
  warmWaveCacheStatuses: string[];
}

interface OverviewAndTurboProps {
  mode: 'inicio' | 'turbo';
  project: ProjectRecord;
  overview: SystemOverview;
  samples: ProfilerSample[];
  auditLogs: AuditEntry[];
  busyAction: string | null;
  onNavigate: (view: string) => void;
  onRunProfile: () => Promise<void>;
  onUpdateTurbo: (patch: Partial<TurboLayerState>) => Promise<void>;
  onRunWebOptimizer: (apply: boolean) => Promise<void>;
  onClearCache: () => Promise<void>;
  onRunHttpBench: () => Promise<HttpBenchResult | null>;
  onProbeNetwork: (url: string) => Promise<NetworkProbeResult | null>;
  onRollbackModule: (moduleId: string, reason: string) => Promise<void>;
}

export const OverviewAndTurbo: React.FC<OverviewAndTurboProps> = ({
  mode,
  project,
  overview,
  samples,
  auditLogs,
  busyAction,
  onNavigate,
  onRunProfile,
  onUpdateTurbo,
  onRunWebOptimizer,
  onClearCache,
  onRunHttpBench,
  onProbeNetwork,
  onRollbackModule,
}) => {
  const [httpBench, setHttpBench] = useState<HttpBenchResult | null>(null);
  const [probeUrl, setProbeUrl] = useState('https://example.com');
  const [lastProbe, setLastProbe] = useState<NetworkProbeResult | null>(
    overview.recentNetworkProbes[0] ?? null,
  );

  const optimizedModules = project.modules.filter((m) => {
    const active = m.versions.find((v) => v.id === m.activeVersionId);
    return active && active.strategy !== 'original';
  });

  const avgComputeMs =
    project.modules.filter((m) => m.lastAvgMs !== null).length > 0
      ? project.modules.reduce((acc, m) => acc + (m.lastAvgMs ?? 0), 0) /
        project.modules.filter((m) => m.lastAvgMs !== null).length
      : null;

  const validatedProposals = project.proposals.filter(
    (p) => p.status === 'validated' || p.status === 'active',
  );

  const handleHttpBenchClick = async () => {
    const res = await onRunHttpBench();
    if (res) setHttpBench(res);
  };

  const handleProbeClick = async (target: string) => {
    const res = await onProbeNetwork(target);
    if (res) setLastProbe(res);
  };

  if (mode === 'inicio') {
    return (
      <div className="space-y-8">
        {/* Hero / Action Strip */}
        <section className="flex flex-col lg:flex-row lg:items-center justify-between gap-6 pb-6 border-b border-slate-200 dark:border-slate-800">
          <div className="space-y-1.5 max-w-3xl">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              {project.primaryLanguage.toUpperCase()} · {project.modules.length} módulos registrados · Modo {project.governanceMode === 'supervised' ? 'Supervisado' : 'Políticas Automáticas'}
            </p>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white text-balance">
              {project.name}
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
              {project.description}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              onClick={onRunProfile}
              disabled={busyAction !== null}
              className="px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0 flex items-center gap-2 cursor-pointer"
            >
              <Play className="w-4 h-4" />
              {busyAction === 'profile' ? 'Midiendo...' : 'Ejecutar Perfilado Real'}
            </button>
            <button
              onClick={() => onNavigate('turbo')}
              className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 flex items-center gap-2 cursor-pointer"
            >
              <Zap className="w-4 h-4 text-blue-500" />
              Panel NOVA TURBO
            </button>
          </div>
        </section>

        {/* 4-column KPI Strip */}
        <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Latencia media medida
            </div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
              {avgComputeMs !== null ? `${avgComputeMs.toFixed(2)} ms` : 'Sin medir'}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Umbral objetivo: {project.latencyThresholdMs} ms
            </div>
          </div>

          <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Módulos optimizados activos
            </div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
              {optimizedModules.length} / {project.modules.length}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {validatedProposals.length} propuestas validadas con pruebas
            </div>
          </div>

          <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Eficiencia NOVA CACHE
            </div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
              {overview.cacheStats.hitRatePercent}% aciertos
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {overview.cacheStats.hits} hits · {overview.cacheStats.bypassesPrivacy} exclusiones privadas
            </div>
          </div>

          <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Reducción Frontend (WEB OPTIMIZER)
            </div>
            <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
              {project.webReport ? `-${project.webReport.totalSavingsPercent}%` : 'Pendiente'}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {project.webReport
                ? `${project.webReport.totalOriginalBytes} B → ${project.webReport.totalOptimizedBytes} B`
                : 'Analiza HTML/CSS/JS sin IA'}
            </div>
          </div>
        </section>

        {/* Modules Status Table + Recent Activity */}
        <section className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          <div className="xl:col-span-2 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Módulos y Runtimes del Proyecto
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Estado en tiempo real bajo contratos NOVA Bridge
                </p>
              </div>
              <button
                onClick={() => onNavigate('optimizaciones')}
                className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
              >
                Ir a optimizaciones <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-5">Módulo</th>
                    <th className="py-2.5 px-4">Versión Activa</th>
                    <th className="py-2.5 px-4 text-right">Latencia Media</th>
                    <th className="py-2.5 px-4 text-right">p95</th>
                    <th className="py-2.5 px-4">Compatibilidad</th>
                    <th className="py-2.5 px-5 text-right">Acción</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                  {project.modules.map((mod) => {
                    const activeVer = mod.versions.find((v) => v.id === mod.activeVersionId) ?? mod.versions[0];
                    const isOptimized = activeVer && activeVer.strategy !== 'original';
                    const isSlow = mod.lastAvgMs !== null && mod.lastAvgMs > project.latencyThresholdMs;
                    return (
                      <tr key={mod.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="py-3 px-5">
                          <div className="font-medium text-slate-900 dark:text-white">{mod.name}</div>
                          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                            {mod.filePath} · {mod.sharedStateKey}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="text-slate-800 dark:text-slate-200 font-medium">
                            {activeVer?.label}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">
                            {activeVer?.language.toUpperCase()}
                            {mod.canaryPercent > 0 ? ` · Canary ${mod.canaryPercent}%` : ' · 100% tráfico'}
                          </div>
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums">
                          {mod.lastAvgMs !== null ? (
                            <span className={isSlow ? 'text-amber-600 dark:text-amber-400 font-medium' : 'text-emerald-600 dark:text-emerald-400'}>
                              {mod.lastAvgMs.toFixed(2)} ms
                            </span>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                          {mod.lastP95Ms !== null ? `${mod.lastP95Ms.toFixed(2)} ms` : '—'}
                        </td>
                        <td className="py-3 px-4 text-xs">
                          <span
                            className={
                              mod.compatibilityState === 'synced'
                                ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                                : mod.compatibilityState === 'revalidation_needed'
                                  ? 'text-amber-600 dark:text-amber-400 font-medium'
                                  : 'text-red-600 dark:text-red-400 font-medium'
                            }
                          >
                            {mod.compatibilityState === 'synced'
                              ? 'Sincronizado'
                              : mod.compatibilityState === 'revalidation_needed'
                                ? 'Revalidación requerida'
                                : 'Incompatible (Revertido)'}
                          </span>
                        </td>
                        <td className="py-3 px-5 text-right">
                          {isOptimized ? (
                            <button
                              onClick={() => onRollbackModule(mod.id, 'Reversión rápida desde Inicio')}
                              disabled={busyAction !== null}
                              className="text-xs font-medium text-amber-600 dark:text-amber-400 hover:underline whitespace-nowrap cursor-pointer"
                            >
                              Restaurar original
                            </button>
                          ) : (
                            <button
                              onClick={() => onNavigate('optimizaciones')}
                              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap cursor-pointer"
                            >
                              Optimizar
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Actividad Reciente
              </h2>
              <button
                onClick={() => onNavigate('historial')}
                className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
              >
                Ver todo
              </button>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-96 overflow-y-auto">
              {auditLogs.slice(0, 7).map((entry) => (
                <div key={entry.id} className="px-5 py-3.5 space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-medium text-slate-700 dark:text-slate-300">{entry.actor}</span>
                    <span className="font-mono tabular-nums">
                      {new Date(entry.createdAt).toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                    </span>
                  </div>
                  <div className="text-sm font-medium text-slate-900 dark:text-white">{entry.summary}</div>
                  <div className="text-xs text-slate-500 dark:text-slate-400 line-clamp-2">{entry.details}</div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* System Capabilities Banner */}
        <section className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Estado de Toolchains y Capacidades Nativas Reales
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Todas las métricas mostradas provienen de subprocesos ejecutados y medidos en este servidor, sin simulaciones.
            </p>
          </div>
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-xs font-mono text-slate-700 dark:text-slate-300">
            {overview.adapters.map((ad) => (
              <span key={ad.id}>
                {ad.name}:{' '}
                <strong className={ad.available ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}>
                  {ad.available ? ad.version || 'Listo' : 'No instalado'}
                </strong>
              </span>
            ))}
          </div>
        </section>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // MODE: 'turbo' (Rendimiento General — NOVA TURBO)
  // ---------------------------------------------------------------------------
  const turbo = project.turboState;
  const recentSamples = samples.slice(0, 10);

  return (
    <div className="space-y-8">
      <header className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Motor Determinista Universal · Cero IA Obligatoria · Compatible con Proyectos Importados
          </p>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-white mt-1">
            Rendimiento General (NOVA TURBO)
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
            Control unificado de aceleración frontend, peticiones HTTP, caché multicapa, latencia de red, seguridad y reversión.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            onClick={handleHttpBenchClick}
            disabled={busyAction !== null}
            className="px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg transition-colors whitespace-nowrap shrink-0 flex items-center gap-2 cursor-pointer"
          >
            <Zap className="w-4 h-4" />
            {busyAction === 'http-bench' ? 'Midiendo HTTP+Caché...' : 'Benchmark HTTP + Caché Real'}
          </button>
          <button
            onClick={() => onRunWebOptimizer(true)}
            disabled={busyAction !== null}
            className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 flex items-center gap-2 cursor-pointer"
          >
            <FileCode2 className="w-4 h-4 text-blue-500" />
            {busyAction === 'web-opt' ? 'Optimizando Assets...' : 'Optimizar Frontend (esbuild + Brotli)'}
          </button>
        </div>
      </header>

      {/* Deterministic Subsystems Control Grid */}
      <section className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* NOVA HTTP */}
        <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-sm text-slate-900 dark:text-white">
              <Activity className="w-4 h-4 text-blue-500" /> NOVA HTTP
            </div>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
              HTTP/1.1 · H2
            </span>
          </div>
          <div className="space-y-2.5 text-xs">
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-600 dark:text-slate-300">Connection Pooling (Keep-Alive)</span>
              <input
                type="checkbox"
                checked={turbo.httpPooling}
                onChange={(e) => onUpdateTurbo({ httpPooling: e.target.checked })}
                className="accent-blue-600 w-4 h-4"
              />
            </label>
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-600 dark:text-slate-300">Compresión Brotli / Gzip</span>
              <input
                type="checkbox"
                checked={turbo.httpCompression}
                onChange={(e) => onUpdateTurbo({ httpCompression: e.target.checked })}
                className="accent-blue-600 w-4 h-4"
              />
            </label>
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-600 dark:text-slate-300">Deduplicación en vuelo (Coalescing)</span>
              <input
                type="checkbox"
                checked={turbo.httpCoalescing}
                onChange={(e) => onUpdateTurbo({ httpCoalescing: e.target.checked })}
                className="accent-blue-600 w-4 h-4"
              />
            </label>
          </div>
        </div>

        {/* NOVA CACHE */}
        <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-sm text-slate-900 dark:text-white">
              <Database className="w-4 h-4 text-emerald-500" /> NOVA CACHE
            </div>
            <button
              onClick={onClearCache}
              className="text-xs text-slate-500 hover:text-red-500 flex items-center gap-1 cursor-pointer"
              title="Vaciar caché"
            >
              <Trash2 className="w-3.5 h-3.5" /> Vaciar
            </button>
          </div>
          <div className="space-y-2 text-xs">
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-600 dark:text-slate-300">Caché inteligente activa (LRU)</span>
              <input
                type="checkbox"
                checked={turbo.cacheEnabled}
                onChange={(e) => onUpdateTurbo({ cacheEnabled: e.target.checked })}
                className="accent-blue-600 w-4 h-4"
              />
            </label>
            <div className="flex items-center justify-between text-slate-600 dark:text-slate-300 font-mono tabular-nums">
              <span>Entradas / Uso:</span>
              <span>
                {overview.cacheStats.entries} · {(overview.cacheStats.usedBytes / 1024).toFixed(1)} KB
              </span>
            </div>
            <div className="flex items-center justify-between text-slate-600 dark:text-slate-300 font-mono tabular-nums">
              <span>Tasa aciertos / Privadas:</span>
              <span>
                {overview.cacheStats.hitRatePercent}% · {overview.cacheStats.bypassesPrivacy} excluidas
              </span>
            </div>
          </div>
        </div>

        {/* NOVA NETWORK */}
        <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-sm text-slate-900 dark:text-white">
              <Globe className="w-4 h-4 text-blue-500" /> NOVA NETWORK
            </div>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
              {overview.capabilities.http3 ? 'H3 listo' : 'H3 sin QUIC host'}
            </span>
          </div>
          <div className="space-y-2 text-xs">
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-600 dark:text-slate-300">Caché DNS local + Pool</span>
              <input
                type="checkbox"
                checked={turbo.networkDnsCache}
                onChange={(e) => onUpdateTurbo({ networkDnsCache: e.target.checked })}
                className="accent-blue-600 w-4 h-4"
              />
            </label>
            <div className="text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              {lastProbe
                ? lastProbe.allowed
                  ? `Último RTT: ${lastProbe.totalMs} ms (DNS ${lastProbe.dnsMs} · TCP ${lastProbe.tcpMs})`
                  : `Bloqueado: ${lastProbe.blockedReason}`
                : 'Ejecuta una sonda para medir DNS/TCP/TLS'}
            </div>
          </div>
        </div>

        {/* NOVA SHIELD & AI Policy */}
        <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-sm text-slate-900 dark:text-white">
              <ShieldCheck className="w-4 h-4 text-amber-500" /> SHIELD + IA
            </div>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
              {turbo.aiOptionalEnabled ? 'IA Opcional ON' : '100% Determinista'}
            </span>
          </div>
          <div className="space-y-2.5 text-xs">
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-600 dark:text-slate-300">Rate Limit + Anti-SSRF</span>
              <input
                type="checkbox"
                checked={turbo.shieldRateLimit && turbo.shieldAntiSsrf}
                onChange={(e) =>
                  onUpdateTurbo({
                    shieldRateLimit: e.target.checked,
                    shieldAntiSsrf: e.target.checked,
                  })
                }
                className="accent-blue-600 w-4 h-4"
              />
            </label>
            <label className="flex items-center justify-between cursor-pointer">
              <span className="text-slate-600 dark:text-slate-300">
                IA Opcional Gemini ({overview.capabilities.geminiConfigured ? 'Disponible' : 'Sin clave'})
              </span>
              <input
                type="checkbox"
                checked={turbo.aiOptionalEnabled}
                onChange={(e) => onUpdateTurbo({ aiOptionalEnabled: e.target.checked })}
                className="accent-blue-600 w-4 h-4"
              />
            </label>
          </div>
        </div>
      </section>

      {/* Live HTTP + Cache Benchmark Results */}
      {httpBench && (
        <section className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Comparativa Real HTTP + Coalescing + Caché ({httpBench.concurrency} peticiones concurrentes)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Módulo evaluado: {httpBench.moduleName} mediante llamadas HTTP loopback reales al servidor Express
              </p>
            </div>
            <span className="text-sm font-mono font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums">
              {httpBench.speedupFactor}× más rápido con NOVA TURBO
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
            <div className="p-4 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-md">
              <div className="text-xs text-slate-500 dark:text-slate-400">Sin NOVA TURBO (Directo sin caché)</div>
              <div className="mt-1 text-xl font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                {httpBench.baselineTotalMs} ms
              </div>
              <div className="mt-1 text-xs font-mono text-slate-500 tabular-nums">
                Transferencia: {httpBench.baselineBytes} bytes
              </div>
            </div>
            <div className="p-4 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-md">
              <div className="text-xs text-slate-500 dark:text-slate-400">Ola 1 (Coalescing en vuelo + Brotli)</div>
              <div className="mt-1 text-xl font-mono font-semibold tabular-nums text-blue-600 dark:text-blue-400">
                {httpBench.turboCoalescedMs} ms
              </div>
              <div className="mt-1 text-xs font-mono text-slate-500">
                Caché: {httpBench.firstWaveCacheStatuses.join(', ')}
              </div>
            </div>
            <div className="p-4 bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 rounded-md">
              <div className="text-xs text-slate-500 dark:text-slate-400">Ola 2 (NOVA CACHE caliente + Brotli)</div>
              <div className="mt-1 text-xl font-mono font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
                {httpBench.turboCachedMs} ms
              </div>
              <div className="mt-1 text-xs font-mono text-slate-500 tabular-nums">
                Transferencia: {httpBench.turboBytes} bytes ({httpBench.warmWaveCacheStatuses[0]})
              </div>
            </div>
          </div>
        </section>
      )}

      {/* NOVA WEB OPTIMIZER Report + NOVA NETWORK Probe */}
      <section className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                NOVA WEB OPTIMIZER (Aceleración Frontend)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Minificación esbuild, lazy loading, compresión Brotli y carga diferida sin cambiar diseño
              </p>
            </div>
            <button
              onClick={() => onRunWebOptimizer(false)}
              disabled={busyAction !== null}
              className="px-3 py-1.5 text-xs font-medium bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
            >
              Auditar Assets
            </button>
          </div>
          {project.webReport ? (
            <div className="p-5 space-y-4">
              <div className="grid grid-cols-3 gap-3 text-sm">
                <div>
                  <div className="text-xs text-slate-500">Peso original → optimizado</div>
                  <div className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                    {project.webReport.totalOriginalBytes} B → {project.webReport.totalOptimizedBytes} B
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-500">Ahorro real medido</div>
                  <div className="font-mono font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
                    -{project.webReport.totalSavingsPercent}%
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-500">Carga inicial estimada</div>
                  <div className="font-mono font-semibold tabular-nums text-blue-600 dark:text-blue-400">
                    {project.webReport.originalLoadScoreMs} ms → {project.webReport.optimizedLoadScoreMs} ms
                  </div>
                </div>
              </div>
              <div className="overflow-x-auto border-t border-slate-200 dark:border-slate-800 pt-3">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                      <th className="py-2">Archivo</th>
                      <th className="py-2 text-right">Original</th>
                      <th className="py-2 text-right">Optimizado</th>
                      <th className="py-2 text-right">Ahorro</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {project.webReport.assets.map((asset) => (
                      <tr key={asset.fileName}>
                        <td className="py-2 font-mono text-slate-800 dark:text-slate-200">
                          <div>{asset.fileName}</div>
                          <div className="text-[11px] font-sans text-slate-500">
                            {asset.techniques.join(' · ')}
                          </div>
                        </td>
                        <td className="py-2 text-right font-mono tabular-nums">{asset.originalBytes} B</td>
                        <td className="py-2 text-right font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                          {asset.optimizedBytes} B
                        </td>
                        <td className="py-2 text-right font-mono tabular-nums font-medium">
                          -{asset.savingsPercent}%
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : (
            <div className="p-6 text-sm text-slate-500 dark:text-slate-400">
              Pulsa <strong>Auditar Assets</strong> u <strong>Optimizar Frontend</strong> para medir HTML, CSS y JavaScript del proyecto con esbuild y Brotli.
            </div>
          )}
        </div>

        {/* NOVA NETWORK Real Probe + Anti-SSRF */}
        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              NOVA NETWORK + Escudo Anti-SSRF
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Mide DNS, TCP, TLS y TTFB reales de servicios externos bloqueando rangos privados o metadatos
            </p>
          </div>
          <div className="p-5 space-y-4">
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="url"
                value={probeUrl}
                onChange={(e) => setProbeUrl(e.target.value)}
                placeholder="https://example.com"
                className="flex-1 px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-white"
              />
              <button
                onClick={() => handleProbeClick(probeUrl)}
                disabled={busyAction !== null}
                className="px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
              >
                Medir Conexión
              </button>
              <button
                onClick={() => handleProbeClick('http://169.254.169.254/latest/meta-data/')}
                disabled={busyAction !== null}
                className="px-3 py-2 text-xs font-medium text-amber-600 dark:text-amber-400 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
              >
                Probar Bloqueo SSRF
              </button>
            </div>

            {overview.recentNetworkProbes.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                      <th className="py-2">Destino</th>
                      <th className="py-2">Protocolo</th>
                      <th className="py-2 text-right">DNS / TCP / TLS</th>
                      <th className="py-2 text-right">Total</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {overview.recentNetworkProbes.slice(0, 5).map((p, idx) => (
                      <tr key={`${p.target}-${idx}`}>
                        <td className="py-2 font-mono truncate max-w-[180px]" title={p.target}>
                          <div className={p.allowed ? 'text-slate-800 dark:text-slate-200' : 'text-red-600 dark:text-red-400 font-medium'}>
                            {p.target}
                          </div>
                          {p.blockedReason && (
                            <div className="text-[11px] font-sans text-red-500">{p.blockedReason}</div>
                          )}
                        </td>
                        <td className="py-2 font-mono text-slate-600 dark:text-slate-300">{p.protocol}</td>
                        <td className="py-2 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                          {p.dnsMs} / {p.tcpMs} / {p.tlsMs ?? '—'} ms
                        </td>
                        <td className="py-2 text-right font-mono tabular-nums font-medium">
                          {p.totalMs} ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Live Endpoint Trace Table + Quick Rollback */}
      <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Trazas Recientes de NOVA PROFILER (Extremo a Extremo)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Diferencia entre ejecución de código, puente NOVA Bridge, acierto de caché y compresión HTTP
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Cpu className="w-3.5 h-3.5" />
            <HardDrive className="w-3.5 h-3.5" />
            <span>{recentSamples.length} muestras recientes</span>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">Endpoint</th>
                <th className="py-2.5 px-3">Lenguaje / Causa</th>
                <th className="py-2.5 px-3">Caché</th>
                <th className="py-2.5 px-3 text-right">Cómputo</th>
                <th className="py-2.5 px-3 text-right">Puente</th>
                <th className="py-2.5 px-3 text-right">RAM</th>
                <th className="py-2.5 px-5 text-right">Payload</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {recentSamples.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 px-5 text-center text-slate-500">
                    Ejecuta un perfilado real o el benchmark HTTP para registrar trazas en vivo.
                  </td>
                </tr>
              ) : (
                recentSamples.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 px-5 font-mono text-slate-800 dark:text-slate-200">{s.endpoint}</td>
                    <td className="py-2.5 px-3 text-slate-600 dark:text-slate-300">
                      {s.language.toUpperCase()} · {s.causeCategory}
                    </td>
                    <td className="py-2.5 px-3 font-mono">
                      <span
                        className={
                          s.cacheStatus === 'HIT'
                            ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                            : 'text-slate-500'
                        }
                      >
                        {s.cacheStatus}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums">{s.computeMs.toFixed(2)} ms</td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-500">
                      {s.bridgeMs.toFixed(2)} ms
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums">{s.memoryKb} KB</td>
                    <td className="py-2.5 px-5 text-right font-mono tabular-nums">
                      {s.payloadBytes} B (×{s.compressionRatio})
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Active Optimized Rollback Strip */}
      {optimizedModules.length > 0 && (
        <section className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="text-sm text-slate-700 dark:text-slate-300">
            <strong>Reversión rápida disponible:</strong> {optimizedModules.length} módulo(s) ejecutándose con versión optimizada.
          </div>
          <div className="flex flex-wrap gap-2">
            {optimizedModules.map((m) => (
              <button
                key={m.id}
                onClick={() => onRollbackModule(m.id, 'Rollback desde panel NOVA TURBO')}
                className="px-3 py-1.5 text-xs font-medium text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-800 rounded-md hover:bg-amber-50 dark:hover:bg-amber-950/30 flex items-center gap-1.5 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Revertir {m.name}
              </button>
            ))}
          </div>
        </section>
      )}
    </div>
  );
};
