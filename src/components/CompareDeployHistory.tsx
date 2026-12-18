import React, { useState } from 'react';
import {
  CheckCircle2,
  GitCompare,
  History,
  Rocket,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  Terminal,
  XCircle,
} from 'lucide-react';
import type {
  AuditEntry,
  CodeSecurityFinding,
  ConsoleCommandResult,
  ProfilerSample,
  ProjectRecord,
  SystemOverview,
} from '../types.ts';

interface CompareDeployHistoryProps {
  mode: 'comparador' | 'despliegues' | 'historial' | 'seguridad';
  project: ProjectRecord;
  overview: SystemOverview;
  samples: ProfilerSample[];
  auditLogs: AuditEntry[];
  selectedProposalId: string | null;
  busyAction: string | null;
  onSelectProposalId: (id: string) => void;
  onDeployModule: (
    moduleId: string,
    versionId: string,
    mode: 'active' | 'canary' | 'shadow',
    canaryPercent?: number,
  ) => Promise<{ shadowResult?: { passed: boolean; summary: string } } | null>;
  onRollbackModule: (moduleId: string, reason: string) => Promise<void>;
  onRunSecurityScan: () => Promise<CodeSecurityFinding[] | null>;
  onExecConsole: (command: string) => Promise<ConsoleCommandResult | null>;
}

export const CompareDeployHistory: React.FC<CompareDeployHistoryProps> = ({
  mode,
  project,
  overview,
  samples,
  auditLogs,
  selectedProposalId,
  busyAction,
  onSelectProposalId,
  onDeployModule,
  onRollbackModule,
  onRunSecurityScan,
  onExecConsole,
}) => {
  const [shadowMsg, setShadowMsg] = useState<string | null>(null);
  const [auditQuery, setAuditQuery] = useState('');
  const [auditActionFilter, setAuditActionFilter] = useState('all');
  const [securityFindings, setSecurityFindings] = useState<CodeSecurityFinding[] | null>(null);
  const [consoleInput, setConsoleInput] = useState('status');
  const [consoleHistory, setConsoleHistory] = useState<ConsoleCommandResult[]>([]);

  const runConsole = async (cmd: string) => {
    const trimmed = cmd.trim();
    if (!trimmed) return;
    const res = await onExecConsole(trimmed);
    if (res) {
      setConsoleHistory((prev) => [res, ...prev].slice(0, 10));
    }
  };

  if (mode === 'comparador') {
    const preparedProposals = project.proposals.filter((p) => p.candidateVersionId !== null);
    const activeProp =
      preparedProposals.find((p) => p.id === selectedProposalId) ?? preparedProposals[0] ?? null;
    const mod = activeProp ? project.modules.find((m) => m.id === activeProp.moduleId) : null;
    const origVer = mod?.versions.find((v) => v.strategy === 'original') ?? mod?.versions[0];
    const candVer = activeProp?.candidateVersionId
      ? mod?.versions.find((v) => v.id === activeProp.candidateVersionId)
      : null;

    const speedup =
      activeProp?.baselineMetrics &&
      activeProp?.candidateMetrics &&
      activeProp.candidateMetrics.avgMs > 0
        ? (activeProp.baselineMetrics.avgMs / activeProp.candidateMetrics.avgMs).toFixed(1)
        : null;

    return (
      <div className="space-y-8">
        <header className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h1 className="text-2xl font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <GitCompare className="w-5 h-5 text-blue-500" /> Comparador de Versiones y Benchmarks
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
              Inspección lado a lado del código original frente a la versión candidata, pruebas de equivalencia y métricas reales medidas.
            </p>
          </div>
          {preparedProposals.length > 0 && (
            <select
              value={activeProp?.id ?? ''}
              onChange={(e) => onSelectProposalId(e.target.value)}
              className="px-3 py-2 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg"
            >
              {preparedProposals.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.moduleName} ({p.status})
                </option>
              ))}
            </select>
          )}
        </header>

        {!activeProp || !mod || !origVer || !candVer ? (
          <div className="p-8 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg text-center text-sm text-slate-500">
            Aún no hay versiones candidatas compiladas. Ve a <strong>Optimizaciones</strong> y prepara al menos una propuesta para compararla aquí.
          </div>
        ) : (
          <>
            {/* Real Benchmark Comparison Table */}
            <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                    Benchmark Real Equivalente ({activeProp.baselineMetrics?.iterations ?? 0} iteraciones tras warm-up)
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    {activeProp.validationSummary}
                  </p>
                </div>
                {speedup && (
                  <span className="text-sm font-mono font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums">
                    {speedup}× aceleración real
                  </span>
                )}
              </div>

              {activeProp.baselineMetrics && activeProp.candidateMetrics ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                        <th className="py-2.5 px-5">Métrica Medida</th>
                        <th className="py-2.5 px-4 text-right">Original ({origVer.label})</th>
                        <th className="py-2.5 px-4 text-right">Candidata ({candVer.label})</th>
                        <th className="py-2.5 px-5 text-right">Diferencia</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono tabular-nums">
                      <tr>
                        <td className="py-2.5 px-5 font-sans text-slate-700 dark:text-slate-300">Latencia media</td>
                        <td className="py-2.5 px-4 text-right">{activeProp.baselineMetrics.avgMs} ms</td>
                        <td className="py-2.5 px-4 text-right text-emerald-600 dark:text-emerald-400 font-semibold">
                          {activeProp.candidateMetrics.avgMs} ms
                        </td>
                        <td className="py-2.5 px-5 text-right">
                          {(((activeProp.candidateMetrics.avgMs - activeProp.baselineMetrics.avgMs) / activeProp.baselineMetrics.avgMs) * 100).toFixed(1)}%
                        </td>
                      </tr>
                      <tr>
                        <td className="py-2.5 px-5 font-sans text-slate-700 dark:text-slate-300">Percentil p95 / p99</td>
                        <td className="py-2.5 px-4 text-right">
                          {activeProp.baselineMetrics.p95Ms} / {activeProp.baselineMetrics.p99Ms} ms
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          {activeProp.candidateMetrics.p95Ms} / {activeProp.candidateMetrics.p99Ms} ms
                        </td>
                        <td className="py-2.5 px-5 text-right">Medido</td>
                      </tr>
                      <tr>
                        <td className="py-2.5 px-5 font-sans text-slate-700 dark:text-slate-300">Operaciones por segundo</td>
                        <td className="py-2.5 px-4 text-right">{activeProp.baselineMetrics.opsPerSec} ops/s</td>
                        <td className="py-2.5 px-4 text-right text-blue-600 dark:text-blue-400 font-semibold">
                          {activeProp.candidateMetrics.opsPerSec} ops/s
                        </td>
                        <td className="py-2.5 px-5 text-right">{speedup}×</td>
                      </tr>
                      <tr>
                        <td className="py-2.5 px-5 font-sans text-slate-700 dark:text-slate-300">Memoria RSS pico</td>
                        <td className="py-2.5 px-4 text-right">{activeProp.baselineMetrics.peakMemoryKb} KB</td>
                        <td className="py-2.5 px-4 text-right">{activeProp.candidateMetrics.peakMemoryKb} KB</td>
                        <td className="py-2.5 px-5 text-right">
                          {activeProp.candidateMetrics.peakMemoryKb - activeProp.baselineMetrics.peakMemoryKb} KB
                        </td>
                      </tr>
                      <tr>
                        <td className="py-2.5 px-5 font-sans text-slate-700 dark:text-slate-300">Errores durante prueba</td>
                        <td className="py-2.5 px-4 text-right">{activeProp.baselineMetrics.errorCount}</td>
                        <td className="py-2.5 px-4 text-right">{activeProp.candidateMetrics.errorCount}</td>
                        <td className="py-2.5 px-5 text-right">0 regresiones</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-5 text-xs text-red-600 dark:text-red-400">
                  Benchmark omitido porque la candidata falló la validación de equivalencia funcional.
                </div>
              )}
            </section>

            {/* Validation Cases Table */}
            <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Pruebas de Equivalencia Funcional y Casos Límite ({activeProp.validationCases.length})
                </h2>
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {activeProp.validationCases.map((vc) => (
                  <div key={vc.name} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                        {vc.passed ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                        ) : (
                          <XCircle className="w-4 h-4 text-red-500" />
                        )}
                        {vc.name} <span className="font-mono text-slate-500">({vc.kind})</span>
                      </div>
                      {vc.error && <div className="text-red-500">{vc.error}</div>}
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-[11px] max-w-2xl">
                      <div className="p-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded truncate">
                        Original: {JSON.stringify(vc.expectedOutput)}
                      </div>
                      <div className="p-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded truncate">
                        Candidata: {JSON.stringify(vc.actualOutput)}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </section>

            {/* Side-by-side Code Diff */}
            <section className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Original Conservada — {origVer.label} ({origVer.language})
                </div>
                <pre className="p-4 text-xs font-mono overflow-x-auto max-h-96 text-slate-800 dark:text-slate-200 bg-slate-50 dark:bg-slate-950">
                  {origVer.sourceCode}
                </pre>
              </div>
              <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Candidata — {candVer.label} ({candVer.language})
                </div>
                <pre className="p-4 text-xs font-mono overflow-x-auto max-h-96 text-slate-800 dark:text-slate-200 bg-slate-50 dark:bg-slate-950">
                  {candVer.sourceCode}
                </pre>
              </div>
            </section>
          </>
        )}
      </div>
    );
  }

  if (mode === 'despliegues') {
    return (
      <div className="space-y-8">
        <header className="pb-6 border-b border-slate-200 dark:border-slate-800">
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <Rocket className="w-5 h-5 text-blue-500" /> Despliegues Controlados, Canary y Rollback
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
            Promueve versiones validadas gradualmente (Shadow → Canary → 100%) o ejecuta una reversión instantánea al código original conservado.
          </p>
        </header>

        {shadowMsg && (
          <div className="p-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-sm text-slate-800 dark:text-slate-200">
            {shadowMsg}
          </div>
        )}

        <section className="space-y-5">
          {project.modules.map((mod) => {
            const origVer = mod.versions.find((v) => v.strategy === 'original') ?? mod.versions[0];
            const validatedCands = mod.versions.filter(
              (v) => v.strategy !== 'original' && v.status !== 'rejected',
            );
            const activeVer = mod.versions.find((v) => v.id === mod.activeVersionId) ?? origVer;
            const isOptimizedActive = activeVer && activeVer.strategy !== 'original';

            return (
              <div
                key={mod.id}
                className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4"
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                      {mod.name}
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                      Activa: {activeVer?.label} ({activeVer?.trafficPercent}%)
                      {mod.canaryPercent > 0 ? ` · Canary: ${mod.canaryPercent}%` : ''}
                    </p>
                  </div>

                  {(isOptimizedActive || mod.canaryPercent > 0) && (
                    <button
                      onClick={() => onRollbackModule(mod.id, 'Reversión controlada desde Despliegues')}
                      disabled={busyAction !== null}
                      className="px-3.5 py-1.5 text-xs font-medium text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-800 hover:bg-amber-50 dark:hover:bg-amber-950/30 rounded-md flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      Rollback Instantáneo a Python Original
                    </button>
                  )}
                </div>

                {validatedCands.length === 0 ? (
                  <div className="text-xs text-slate-500">
                    Sin candidatas validadas listas para activar. Prepara una optimización primero.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-slate-200 dark:border-slate-800">
                    {validatedCands.map((cand) => (
                      <div
                        key={cand.id}
                        className="py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                      >
                        <div>
                          <div className="text-sm font-medium text-slate-900 dark:text-white">
                            {cand.label} · <span className="font-mono text-xs text-slate-500">{cand.status}</span>
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">{cand.notes}</div>
                        </div>
                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                          <button
                            onClick={async () => {
                              const res = await onDeployModule(mod.id, cand.id, 'shadow');
                              if (res?.shadowResult) setShadowMsg(`${mod.name}: ${res.shadowResult.summary}`);
                            }}
                            disabled={busyAction !== null}
                            className="px-3 py-1.5 text-xs font-medium bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md cursor-pointer"
                          >
                            Shadow Traffic
                          </button>
                          <button
                            onClick={() => onDeployModule(mod.id, cand.id, 'canary', 25)}
                            disabled={busyAction !== null}
                            className="px-3 py-1.5 text-xs font-medium bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md cursor-pointer"
                          >
                            Canary 25%
                          </button>
                          <button
                            onClick={() => onDeployModule(mod.id, cand.id, 'canary', 50)}
                            disabled={busyAction !== null}
                            className="px-3 py-1.5 text-xs font-medium bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md cursor-pointer"
                          >
                            Canary 50%
                          </button>
                          <button
                            onClick={() => onDeployModule(mod.id, cand.id, 'active', 100)}
                            disabled={busyAction !== null}
                            className="px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md cursor-pointer"
                          >
                            Activar 100%
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </section>
      </div>
    );
  }

  if (mode === 'historial') {
    const filteredLogs = auditLogs.filter((log) => {
      const matchesAction = auditActionFilter === 'all' || log.action === auditActionFilter;
      const q = auditQuery.trim().toLowerCase();
      const matchesQuery =
        !q ||
        log.summary.toLowerCase().includes(q) ||
        log.details.toLowerCase().includes(q) ||
        log.actor.toLowerCase().includes(q);
      return matchesAction && matchesQuery;
    });

    const timelineSamples = [...samples].slice(0, 24).reverse();
    const maxSampleMs = Math.max(1, ...timelineSamples.map((s) => s.totalMs));

    return (
      <div className="space-y-8">
        <header className="pb-6 border-b border-slate-200 dark:border-slate-800">
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <History className="w-5 h-5 text-blue-500" /> Historial Inmutable y Línea Temporal de Rendimiento
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
            Registro completo filtrable de compilaciones, pruebas, aprobaciones, revalidaciones de compatibilidad y tendencia histórica medida.
          </p>
        </header>

        {/* Historical Telemetry SVG Timeline */}
        {timelineSamples.length > 0 && (
          <section className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-900 dark:text-white text-sm">
                Tendencia Histórica de Latencia Total Medida ({timelineSamples.length} últimas ejecuciones)
              </span>
              <span className="font-mono text-slate-500">Máx: {maxSampleMs.toFixed(2)} ms</span>
            </div>
            <svg viewBox="0 0 640 120" className="w-full h-28">
              {timelineSamples.map((s, idx) => {
                const barW = Math.max(8, Math.floor(600 / timelineSamples.length) - 4);
                const x = 10 + idx * (barW + 4);
                const h = Math.max(4, Math.round((s.totalMs / maxSampleMs) * 86));
                const y = 96 - h;
                return (
                  <rect
                    key={s.id}
                    x={x}
                    y={y}
                    width={barW}
                    height={h}
                    rx="2"
                    className={
                      s.cacheStatus === 'HIT'
                        ? 'fill-emerald-500'
                        : s.language === 'cpp'
                          ? 'fill-blue-500'
                          : 'fill-amber-500'
                    }
                  >
                    <title>{`${s.moduleId} (${s.language}): ${s.totalMs} ms`}</title>
                  </rect>
                );
              })}
              <line x1="10" y1="98" x2="630" y2="98" className="stroke-slate-300 dark:stroke-slate-700" strokeWidth="1" />
            </svg>
          </section>
        )}

        {/* Search & Filter Strip */}
        <section className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={auditQuery}
              onChange={(e) => setAuditQuery(e.target.value)}
              placeholder="Buscar por módulo, actor, resumen o detalle..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg"
            />
          </div>
          <select
            value={auditActionFilter}
            onChange={(e) => setAuditActionFilter(e.target.value)}
            className="px-3 py-2 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg"
          >
            <option value="all">Todas las acciones ({auditLogs.length})</option>
            <option value="profile_run">Perfilado</option>
            <option value="proposal_generated">Propuestas</option>
            <option value="validation_passed">Validaciones OK</option>
            <option value="validation_failed">Rechazos Validator</option>
            <option value="version_promoted">Promociones</option>
            <option value="rollback_executed">Rollbacks</option>
            <option value="web_optimized">Web Optimizer</option>
          </select>
        </section>

        <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {filteredLogs.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No hay eventos que coincidan con el filtro aplicado.
              </div>
            ) : (
              filteredLogs.map((log) => (
                <div key={log.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="space-y-1">
                    <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      {new Date(log.createdAt).toLocaleString('es-ES')} · {log.actor} · {log.action}
                    </div>
                    <div className="text-sm font-medium text-slate-900 dark:text-white">{log.summary}</div>
                    <div className="text-xs text-slate-600 dark:text-slate-300">{log.details}</div>
                  </div>
                  {log.canRollback && log.moduleId && (
                    <button
                      onClick={() => onRollbackModule(log.moduleId!, `Restauración desde evento ${log.id}`)}
                      disabled={busyAction !== null}
                      className="px-3 py-1.5 text-xs font-medium text-amber-700 dark:text-amber-400 border border-amber-300 dark:border-amber-800 rounded-md whitespace-nowrap shrink-0 flex items-center gap-1.5 cursor-pointer"
                    >
                      <RotateCcw className="w-3.5 h-3.5" /> Restaurar
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </section>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // MODE: 'seguridad' (Lenguajes + NOVA SHIELD)
  // ---------------------------------------------------------------------------
  return (
    <div className="space-y-8">
      <header className="pb-6 border-b border-slate-200 dark:border-slate-800">
        <h1 className="text-2xl font-semibold text-slate-900 dark:text-white flex items-center gap-2">
          <Shield className="w-5 h-5 text-blue-500" /> Lenguajes Instalados y NOVA SHIELD
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
          Inventario real de adaptadores del sistema, aislamiento de sandboxes, protección Anti-SSRF, privacidad de caché y registro de seguridad.
        </p>
      </header>

      {/* Language Adapters Grid */}
      <section className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {overview.adapters.map((ad) => (
          <div
            key={ad.id}
            className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-2.5"
          >
            <div className="flex items-center justify-between">
              <div className="font-semibold text-slate-900 dark:text-white">{ad.name}</div>
              <span
                className={`text-xs font-mono font-medium ${
                  ad.available ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                }`}
              >
                {ad.available ? 'Disponible' : 'No instalado'}
              </span>
            </div>
            <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
              {ad.version || `Comando requerido: ${ad.command}`} · {ad.compilerOrRuntime}
            </div>
            <div className="text-xs text-slate-600 dark:text-slate-300">
              <strong>Capacidades:</strong> {ad.capabilities.join(' · ')}
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              <strong>Restricciones:</strong> {ad.restrictions.join(' · ')}
            </div>
          </div>
        ))}
      </section>

      {/* Shield Rules & Events */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-3 text-xs">
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Controles Activos de NOVA SHIELD
          </h2>
          <ul className="space-y-2 text-slate-600 dark:text-slate-300">
            <li>• <strong>Aislamiento de Sandboxes:</strong> {overview.capabilities.sandboxIsolation}</li>
            <li>• <strong>Protección Anti-SSRF:</strong> Bloqueo de IPs privadas (10.x, 127.x, 192.168.x, 169.254.169.254) en sondas externas.</li>
            <li>• <strong>Privacidad en Caché:</strong> Solicitudes con Authorization, Cookie o Cache-Control: private/no-store excluidas automáticamente.</li>
            <li>• <strong>Límite de Tasa (Rate Limit):</strong> Token bucket de 240 req/min por cliente en endpoints de invocación.</li>
            <li>• <strong>Validación Previa Obligatoria:</strong> Bloqueo estricto si una candidata falla un caso estándar, borde o fuzz.</li>
          </ul>
        </div>

        <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Bitácora de Seguridad NOVA SHIELD
            </h2>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-72 overflow-y-auto text-xs">
            {overview.securityEvents.map((ev) => (
              <div key={ev.id} className="p-3.5 space-y-1">
                <div className="flex items-center justify-between font-mono text-slate-500">
                  <span
                    className={
                      ev.severity === 'blocked'
                        ? 'text-red-500 font-semibold'
                        : ev.severity === 'warning'
                          ? 'text-amber-500 font-semibold'
                          : 'text-blue-500'
                    }
                  >
                    {ev.category.toUpperCase()} · {ev.severity}
                  </span>
                  <span>{new Date(ev.createdAt).toLocaleTimeString('es-ES')}</span>
                </div>
                <div className="text-slate-800 dark:text-slate-200">{ev.message}</div>
                <div className="font-mono text-[11px] text-slate-500 truncate">{ev.target}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Static Code Security & Secret Scanner */}
      <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-500" /> Escáner Estático de Código y Secretos (NOVA SHIELD)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Analiza todos los archivos reales del workspace buscando eval/exec, shell=True, XSS, SQL dinámico o secretos expuestos
            </p>
          </div>
          <button
            onClick={async () => {
              const res = await onRunSecurityScan();
              if (res) setSecurityFindings(res);
            }}
            disabled={busyAction !== null}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md whitespace-nowrap cursor-pointer"
          >
            {busyAction === 'sec-scan' ? 'Escaneando...' : 'Escanear Código y Secretos'}
          </button>
        </div>
        {securityFindings !== null && (
          <div className="overflow-x-auto">
            {securityFindings.length === 0 ? (
              <div className="p-5 text-xs text-emerald-600 dark:text-emerald-400">
                Escaneo limpio: 0 hallazgos de riesgo detectados en el workspace.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                    <th className="py-2.5 px-5">Archivo : Línea</th>
                    <th className="py-2.5 px-3">Severidad</th>
                    <th className="py-2.5 px-3">Regla</th>
                    <th className="py-2.5 px-5">Recomendación</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {securityFindings.map((f) => (
                    <tr key={f.id}>
                      <td className="py-2.5 px-5 font-mono text-slate-800 dark:text-slate-200">
                        <div>{f.filePath}:{f.line}</div>
                        <div className="text-[11px] text-slate-500 truncate max-w-xs">{f.snippet}</div>
                      </td>
                      <td className="py-2.5 px-3 font-mono font-semibold uppercase">
                        <span className={f.severity === 'high' ? 'text-red-500' : f.severity === 'medium' ? 'text-amber-500' : 'text-slate-500'}>
                          {f.severity}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-700 dark:text-slate-300">{f.rule}</td>
                      <td className="py-2.5 px-5 text-slate-600 dark:text-slate-400">{f.recommendation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </section>

      {/* Integrated NOVA CONSOLE Terminal */}
      <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <Terminal className="w-4 h-4 text-blue-500" /> NOVA CONSOLE — Terminal Operativa Real
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Ejecuta diagnósticos, benchmarks SQL, escaneos o rollbacks reales directamente desde consola
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {['help', 'status', 'check', 'profile', 'sql-bench', 'scan'].map((cmd) => (
              <button
                key={cmd}
                onClick={() => void runConsole(cmd)}
                disabled={busyAction !== null}
                className="px-2.5 py-1 text-[11px] font-mono bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 rounded cursor-pointer"
              >
                {cmd}
              </button>
            ))}
          </div>
        </div>
        <div className="p-5 space-y-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runConsole(consoleInput);
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              value={consoleInput}
              onChange={(e) => setConsoleInput(e.target.value)}
              placeholder="Escribe un comando (help, status, profile, sql-bench, scan, rollback <modulo>)"
              className="flex-1 px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md"
            />
            <button
              type="submit"
              disabled={busyAction !== null}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md cursor-pointer"
            >
              Ejecutar
            </button>
          </form>
          {consoleHistory.length > 0 && (
            <div className="space-y-2 max-h-64 overflow-y-auto">
              {consoleHistory.map((item, idx) => (
                <div
                  key={`${item.executedAt}-${idx}`}
                  className="p-3 bg-slate-950 text-slate-100 rounded-md font-mono text-xs border border-slate-800"
                >
                  <div className="text-blue-400">$ nova {item.command}</div>
                  <pre className={`mt-1 whitespace-pre-wrap ${item.ok ? 'text-emerald-300' : 'text-red-400'}`}>
                    {item.output}
                  </pre>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
