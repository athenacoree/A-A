import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Cpu,
  Layers,
  Package,
  Play,
  ShieldCheck,
  Sliders,
  Sparkles,
  XCircle,
} from 'lucide-react';
import type {
  LanguageWeights,
  OptimizationProposal,
  ProfilerSample,
  ProjectRecord,
  SystemOverview,
} from '../types.ts';

interface BatchResult {
  waves: Array<{ wave: number; moduleNames: string[]; parallel: boolean; reason: string }>;
  results: OptimizationProposal[];
}

interface ProfilerAndOptimizeProps {
  mode: 'rendimiento' | 'optimizaciones';
  project: ProjectRecord;
  overview: SystemOverview;
  samples: ProfilerSample[];
  busyAction: string | null;
  onRunProfile: (runs?: number) => Promise<void>;
  onAnalyze: () => Promise<void>;
  onPrepareProposal: (
    proposalId: string,
    opts?: { useOptionalAi?: boolean; simulateRegressionTest?: boolean },
  ) => Promise<void>;
  onRunBatch: (proposalIds: string[]) => Promise<BatchResult | null>;
  onToggleDependency: (depId: string) => Promise<void>;
  onUpdateWeights: (weights: Partial<LanguageWeights>) => Promise<void>;
  onRunPolicyCycle: () => Promise<void>;
  onRunFuzz: (moduleId: string) => Promise<{
    moduleName: string;
    candidateLabel: string;
    passed: boolean;
    summary: string;
  } | null>;
  onOpenComparator: (proposalId: string) => void;
}

export const ProfilerAndOptimize: React.FC<ProfilerAndOptimizeProps> = ({
  mode,
  project,
  overview,
  samples,
  busyAction,
  onRunProfile,
  onAnalyze,
  onPrepareProposal,
  onRunBatch,
  onToggleDependency,
  onUpdateWeights,
  onRunPolicyCycle,
  onRunFuzz,
  onOpenComparator,
}) => {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [batchResult, setBatchResult] = useState<BatchResult | null>(null);
  const [useAiForNext, setUseAiForNext] = useState(false);
  const [weightsDraft, setWeightsDraft] = useState<LanguageWeights>(project.languageWeights);
  const [fuzzResults, setFuzzResults] = useState<Record<string, { passed: boolean; summary: string }>>({});

  useEffect(() => {
    setWeightsDraft(project.languageWeights);
  }, [project.id, project.languageWeights]);

  if (mode === 'rendimiento') {
    return (
      <div className="space-y-8">
        <header className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h1 className="text-2xl font-semibold text-slate-900 dark:text-white">
              NOVA PROFILER — Medición de Rendimiento Real
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
              Mide latencia de cómputo, sobrecarga de puente NOVA Bridge, memoria RSS y compresión sobre procesos reales sin modificar el código fuente.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              onClick={() => onRunProfile(3)}
              disabled={busyAction !== null}
              className="px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg flex items-center gap-2 whitespace-nowrap cursor-pointer"
            >
              <Play className="w-4 h-4" />
              {busyAction === 'profile' ? 'Ejecutando...' : 'Perfilar Módulos (×3)'}
            </button>
            <button
              onClick={() => onRunProfile(6)}
              disabled={busyAction !== null}
              className="px-3 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg whitespace-nowrap cursor-pointer"
            >
              Carga ×6
            </button>
          </div>
        </header>

        {/* Per-Module Latency Summary */}
        <section className="grid grid-cols-1 md:grid-cols-3 gap-5">
          {project.modules.map((mod) => {
            const activeVer = mod.versions.find((v) => v.id === mod.activeVersionId) ?? mod.versions[0];
            const ratioPct =
              mod.lastAvgMs !== null
                ? Math.min(100, Math.round((mod.lastAvgMs / Math.max(1, project.latencyThresholdMs * 2)) * 100))
                : 0;
            const exceeds = mod.lastAvgMs !== null && mod.lastAvgMs > project.latencyThresholdMs;
            return (
              <div
                key={mod.id}
                className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-3"
              >
                <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-mono">{activeVer?.language.toUpperCase()}</span>
                  <span className="font-mono tabular-nums">{mod.callCount} llamadas</span>
                </div>
                <div className="font-semibold text-base text-slate-900 dark:text-white">{mod.name}</div>
                <div className="grid grid-cols-3 gap-2 pt-1 text-xs">
                  <div>
                    <div className="text-slate-500">Media</div>
                    <div
                      className={`font-mono font-semibold tabular-nums text-sm ${
                        exceeds
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {mod.lastAvgMs !== null ? `${mod.lastAvgMs.toFixed(2)} ms` : '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">p95</div>
                    <div className="font-mono font-semibold tabular-nums text-sm text-slate-800 dark:text-slate-200">
                      {mod.lastP95Ms !== null ? `${mod.lastP95Ms.toFixed(2)} ms` : '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">RAM RSS</div>
                    <div className="font-mono font-semibold tabular-nums text-sm text-slate-800 dark:text-slate-200">
                      {mod.lastMemoryKb !== null ? `${mod.lastMemoryKb} KB` : '—'}
                    </div>
                  </div>
                </div>
                <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${exceeds ? 'bg-amber-500' : 'bg-emerald-500'}`}
                    style={{ width: `${ratioPct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </section>

        {/* Real SVG Telemetry Charts: Compute vs Bridge Overhead & Latency Media vs p95 */}
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Desglose Cómputo vs Puente NOVA Bridge (Muestras Reales)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Azul: cómputo del módulo · Ámbar: sobrecarga de puente IPC/stdio
              </p>
            </div>
            {(() => {
              const latestPerMod = project.modules.map((m) => {
                const s = samples.find((x) => x.moduleId === m.id && x.causeCategory !== 'cache_hit');
                return {
                  name: m.name,
                  compute: s ? s.computeMs : (m.lastAvgMs ?? 0),
                  bridge: s ? s.bridgeMs : 0,
                };
              });
              const maxVal = Math.max(1, ...latestPerMod.map((x) => x.compute + x.bridge));
              return (
                <svg viewBox="0 0 520 175" className="w-full h-44 text-xs">
                  {latestPerMod.map((item, idx) => {
                    const y = 16 + idx * 52;
                    const cW = Math.max(4, Math.round((item.compute / maxVal) * 300));
                    const bW = Math.max(2, Math.round((item.bridge / maxVal) * 300));
                    return (
                      <g key={item.name}>
                        <text x="4" y={y + 12} className="fill-slate-600 dark:fill-slate-300 font-mono text-[11px]">
                          {item.name}
                        </text>
                        <rect x="4" y={y + 18} width={cW} height="16" rx="2" className="fill-blue-500" />
                        <rect x={4 + cW} y={y + 18} width={bW} height="16" rx="2" className="fill-amber-500" />
                        <text
                          x={12 + cW + bW}
                          y={y + 30}
                          className="fill-slate-700 dark:fill-slate-200 font-mono text-[11px]"
                        >
                          {item.compute.toFixed(2)} ms + {item.bridge.toFixed(2)} ms
                        </text>
                      </g>
                    );
                  })}
                </svg>
              );
            })()}
          </div>

          <div className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Comparativa Latencia Media vs Percentil p95
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Verde: latencia media · Pizarra: percentil p95 frente a umbral ({project.latencyThresholdMs} ms)
              </p>
            </div>
            {(() => {
              const maxP95 = Math.max(
                project.latencyThresholdMs,
                ...project.modules.map((m) => m.lastP95Ms ?? m.lastAvgMs ?? 1),
              );
              return (
                <svg viewBox="0 0 520 175" className="w-full h-44 text-xs">
                  {project.modules.map((m, idx) => {
                    const y = 16 + idx * 52;
                    const avgW = Math.max(4, Math.round(((m.lastAvgMs ?? 0) / maxP95) * 320));
                    const p95W = Math.max(4, Math.round(((m.lastP95Ms ?? 0) / maxP95) * 320));
                    return (
                      <g key={m.id}>
                        <text x="4" y={y + 12} className="fill-slate-600 dark:fill-slate-300 font-mono text-[11px]">
                          {m.name} ({m.lastAvgMs?.toFixed(2) ?? '—'} / p95 {m.lastP95Ms?.toFixed(2) ?? '—'} ms)
                        </text>
                        <rect x="4" y={y + 18} width={avgW} height="8" rx="2" className="fill-emerald-500" />
                        <rect x="4" y={y + 28} width={p95W} height="8" rx="2" className="fill-slate-400 dark:fill-slate-600" />
                      </g>
                    );
                  })}
                </svg>
              );
            })()}
          </div>
        </section>

        {/* Detailed Profiler Samples */}
        <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Registro Histórico de Muestras Reales ({samples.length})
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-5">Hora</th>
                  <th className="py-2.5 px-3">Módulo / Lenguaje</th>
                  <th className="py-2.5 px-3">Causa</th>
                  <th className="py-2.5 px-3 text-right">Cómputo</th>
                  <th className="py-2.5 px-3 text-right">Puente</th>
                  <th className="py-2.5 px-3 text-right">Total Pared</th>
                  <th className="py-2.5 px-3 text-right">RAM RSS</th>
                  <th className="py-2.5 px-5 text-right">Caché</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {samples.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="py-8 text-center text-slate-500">
                      Aún no hay mediciones. Pulsa <strong>Perfilar Módulos</strong> para ejecutar los módulos reales.
                    </td>
                  </tr>
                ) : (
                  samples.map((s) => (
                    <tr key={s.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-2.5 px-5 font-mono tabular-nums text-slate-500">
                        {new Date(s.createdAt).toLocaleTimeString('es-ES')}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-800 dark:text-slate-200">
                        {s.moduleId} · {s.language.toUpperCase()}
                      </td>
                      <td className="py-2.5 px-3 text-slate-600 dark:text-slate-300">{s.causeCategory}</td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums font-medium">
                        {s.computeMs.toFixed(2)} ms
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-500">
                        {s.bridgeMs.toFixed(2)} ms
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                        {s.totalMs.toFixed(2)} ms
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums">{s.memoryKb} KB</td>
                      <td className="py-2.5 px-5 text-right font-mono">{s.cacheStatus}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // MODE: 'optimizaciones'
  // ---------------------------------------------------------------------------
  const pendingProposals = project.proposals.filter((p) => p.status === 'pending');

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleBatchClick = async () => {
    const ids = selectedIds.length > 0 ? selectedIds : pendingProposals.map((p) => p.id);
    if (ids.length === 0) return;
    const res = await onRunBatch(ids);
    if (res) {
      setBatchResult(res);
      setSelectedIds([]);
    }
  };

  return (
    <div className="space-y-8">
      <header className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-white">
            Motor de Optimización Autónomo (Múltiples Secciones + Dependencias)
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
            Prioriza optimizaciones deterministas en el mismo ecosistema antes de reimplementar en otro lenguaje. Soporta ejecución paralela sin conflictos.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            onClick={onAnalyze}
            disabled={busyAction !== null}
            className="px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg flex items-center gap-2 whitespace-nowrap cursor-pointer"
          >
            <Cpu className="w-4 h-4" />
            {busyAction === 'analyze' ? 'Analizando...' : 'Detectar Propuestas (Sin IA)'}
          </button>
          {pendingProposals.length > 0 && (
            <button
              onClick={handleBatchClick}
              disabled={busyAction !== null}
              className="px-4 py-2 text-sm font-medium text-slate-800 dark:text-slate-100 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg flex items-center gap-2 whitespace-nowrap cursor-pointer"
            >
              <Layers className="w-4 h-4 text-blue-500" />
              {busyAction === 'batch'
                ? 'Ejecutando Lote...'
                : `Optimizar ${selectedIds.length > 0 ? selectedIds.length : pendingProposals.length} Secciones en Lote`}
            </button>
          )}
          <button
            onClick={onRunPolicyCycle}
            disabled={busyAction !== null}
            className="px-4 py-2 text-sm font-medium text-emerald-700 dark:text-emerald-400 bg-white dark:bg-slate-900 border border-emerald-500/40 hover:bg-emerald-50 dark:hover:bg-emerald-950/30 rounded-lg flex items-center gap-2 whitespace-nowrap cursor-pointer"
          >
            <Bot className="w-4 h-4" />
            {busyAction === 'policy-cycle' ? 'Ejecutando Ciclo...' : 'Ciclo Autónomo (Policy Auto)'}
          </button>
        </div>
      </header>

      {/* Editable Automatic Language Selection Weights */}
      <section className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <Sliders className="w-4 h-4 text-blue-500" /> Pesos Editables de Selección Automática de Lenguaje
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Ajusta las prioridades del proyecto para decidir entre Python, C++17, Rust, Go o Node.js
            </p>
          </div>
          <button
            onClick={() => onUpdateWeights(weightsDraft)}
            disabled={busyAction !== null}
            className="px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md whitespace-nowrap cursor-pointer"
          >
            Guardar Pesos
          </button>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-4 text-xs">
          {(
            [
              ['speed', 'Velocidad'],
              ['concurrency', 'Concurrencia'],
              ['memory', 'Memoria'],
              ['compatibility', 'Compatibilidad'],
              ['maintainability', 'Mantenimiento'],
            ] as const
          ).map(([key, label]) => (
            <div key={key} className="space-y-1">
              <div className="flex justify-between font-mono tabular-nums">
                <span className="font-sans text-slate-600 dark:text-slate-300">{label}</span>
                <span>{weightsDraft[key]}%</span>
              </div>
              <input
                type="range"
                min={0}
                max={70}
                value={weightsDraft[key]}
                onChange={(e) => setWeightsDraft((w) => ({ ...w, [key]: Number(e.target.value) }))}
                className="w-full accent-blue-600"
              />
            </div>
          ))}
        </div>
      </section>

      {/* Batch Execution Wave Report */}
      {batchResult && (
        <section className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-3">
          <div className="text-sm font-semibold text-slate-900 dark:text-white">
            Planificación Paralela Sin Conflictos Ejecutada
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            {batchResult.waves.map((w) => (
              <div
                key={w.wave}
                className="p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md space-y-1"
              >
                <div className="font-semibold text-slate-900 dark:text-white">
                  Ola {w.wave} · {w.parallel ? 'Ejecución en paralelo' : 'Secuenciada por dependencia'}
                </div>
                <div className="font-mono text-blue-600 dark:text-blue-400">
                  Módulos: {w.moduleNames.join(', ')}
                </div>
                <div className="text-slate-500 dark:text-slate-400">{w.reason}</div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Smart Dependency Optimizer (Before Code Rewrite) */}
      <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <Package className="w-4 h-4 text-blue-500" /> Optimización Inteligente de Dependencias
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Detecta bibliotecas lentas o vulnerables en manifiestos antes de reescribir código
            </p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">Paquete / Manifiesto</th>
                <th className="py-2.5 px-3">Problema Detectado</th>
                <th className="py-2.5 px-3">Alternativa Recomendada</th>
                <th className="py-2.5 px-3">Ganancia Estimada</th>
                <th className="py-2.5 px-5 text-right">Acción</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {project.dependencies.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-5 px-5 text-center text-slate-500">
                    No se detectaron dependencias problemáticas en los manifiestos del proyecto.
                  </td>
                </tr>
              ) : (
                project.dependencies.map((dep) => (
                  <tr key={dep.id}>
                    <td className="py-3 px-5">
                      <div className="font-mono font-medium text-slate-900 dark:text-white">
                        {dep.packageName}
                      </div>
                      <div className="text-slate-500">{dep.manifestFile} · {dep.severity}</div>
                      {dep.installStatus && (
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          {dep.installStatus}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-3 text-slate-600 dark:text-slate-300 max-w-xs">{dep.issue}</td>
                    <td className="py-3 px-3 font-mono text-emerald-600 dark:text-emerald-400">
                      {dep.recommendedAlternative}
                    </td>
                    <td className="py-3 px-3 text-slate-700 dark:text-slate-200">{dep.estimatedGain}</td>
                    <td className="py-3 px-5 text-right">
                      <button
                        onClick={() => onToggleDependency(dep.id)}
                        disabled={busyAction !== null}
                        className={`px-3 py-1.5 rounded-md font-medium whitespace-nowrap cursor-pointer ${
                          dep.applied
                            ? 'bg-emerald-600/15 text-emerald-600 dark:text-emerald-400 border border-emerald-600/30'
                            : 'bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700'
                        }`}
                      >
                        {dep.applied ? 'Aplicada (Revertir)' : 'Aplicar en Manifiesto'}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Optional Gemini Toggle Notice */}
      <section className="p-4 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
        <div className="text-slate-600 dark:text-slate-300">
          <strong>Modo de generación de candidatas:</strong>{' '}
          {project.turboState.aiOptionalEnabled && overview.capabilities.geminiConfigured
            ? 'Determinista + IA Opcional Gemini habilitada como respaldo para módulos personalizados.'
            : '100% Determinista sin IA (reglas AST, algoritmos y C++17 nativo).'}
        </div>
        {overview.capabilities.geminiConfigured && project.turboState.aiOptionalEnabled && (
          <label className="flex items-center gap-2 font-medium text-slate-800 dark:text-slate-200 cursor-pointer shrink-0">
            <input
              type="checkbox"
              checked={useAiForNext}
              onChange={(e) => setUseAiForNext(e.target.checked)}
              className="accent-blue-600 w-4 h-4"
            />
            <Sparkles className="w-3.5 h-3.5 text-blue-500" /> Usar Gemini opcional en preparación individual
          </label>
        )}
      </section>

      {/* Optimization Proposals List */}
      <section className="space-y-4">
        {project.proposals.length === 0 ? (
          <div className="p-8 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg text-center space-y-3">
            <p className="text-sm text-slate-600 dark:text-slate-300">
              No hay propuestas generadas todavía. Pulsa <strong>Detectar Propuestas (Sin IA)</strong> para que el analizador examine los módulos y seleccione el mejor lenguaje o estrategia.
            </p>
          </div>
        ) : (
          project.proposals.map((prop) => {
            const isPending = prop.status === 'pending';
            const isValidated = prop.status === 'validated' || prop.status === 'active';
            const isRejected = prop.status === 'rejected';
            return (
              <div
                key={prop.id}
                className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-4"
              >
                <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                  <div className="flex items-start gap-3">
                    {isPending && (
                      <input
                        type="checkbox"
                        checked={selectedIds.includes(prop.id)}
                        onChange={() => toggleSelect(prop.id)}
                        className="mt-1 accent-blue-600 w-4 h-4"
                        title="Incluir en lote paralelo"
                      />
                    )}
                    <div className="space-y-1">
                      <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {prop.moduleName} · Capa: {prop.layer} · Conflicto: {prop.conflictGroup}
                        {prop.dependsOnModuleIds.length > 0
                          ? ` · Depende de ${prop.dependsOnModuleIds.join(', ')}`
                          : ' · Sin conflictos'}
                      </div>
                      <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                        {prop.title}
                      </h3>
                      <p className="text-xs text-slate-600 dark:text-slate-300">{prop.detectedIssue}</p>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        <strong>Causa raíz:</strong> {prop.rootCause}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 text-xs font-medium shrink-0">
                    {isValidated && (
                      <span className="text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                        <CheckCircle2 className="w-4 h-4" /> Validada en benchmark real
                      </span>
                    )}
                    {isRejected && (
                      <span className="text-red-600 dark:text-red-400 flex items-center gap-1">
                        <XCircle className="w-4 h-4" /> Rechazada por Validator
                      </span>
                    )}
                    {isPending && (
                      <span className="text-amber-600 dark:text-amber-400 flex items-center gap-1">
                        <AlertTriangle className="w-4 h-4" /> Pendiente de prueba
                      </span>
                    )}
                  </div>
                </div>

                {/* Automatic Multi-Criteria Language Selector Breakdown */}
                <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
                  <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Selección Automática del Mejor Lenguaje (Recomendado: <span className="font-mono text-blue-600 dark:text-blue-400">{prop.recommendedTarget}</span>)
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
                    {prop.languageScores.map((ls) => (
                      <div
                        key={ls.language}
                        className={`p-2.5 rounded-md border text-xs ${
                          ls.language === prop.recommendedTarget
                            ? 'border-blue-600/50 bg-blue-50/40 dark:bg-blue-950/20'
                            : 'border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40'
                        }`}
                      >
                        <div className="flex items-center justify-between font-medium">
                          <span className="truncate">{ls.language.split(' ')[0]}</span>
                          <span className="font-mono tabular-nums">{ls.totalScore}/100</span>
                        </div>
                        <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                          {ls.available ? 'Toolchain listo' : 'No instalado'}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {prop.validationSummary && (
                  <div className="p-3 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-700 dark:text-slate-300">
                    {prop.validationSummary}
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                  <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                    Contrato conservado: {prop.preserveContract}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      onClick={() => onPrepareProposal(prop.id, { useOptionalAi: useAiForNext })}
                      disabled={busyAction !== null}
                      className="px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-md whitespace-nowrap cursor-pointer"
                    >
                      {busyAction === `prep:${prop.id}`
                        ? 'Compilando y Midiendo...'
                        : 'Preparar, Validar y Medir'}
                    </button>
                    <button
                      onClick={() =>
                        onPrepareProposal(prop.id, { simulateRegressionTest: true })
                      }
                      disabled={busyAction !== null}
                      className="px-3 py-1.5 text-xs font-medium text-amber-700 dark:text-amber-400 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md whitespace-nowrap cursor-pointer"
                    >
                      Probar Rechazo (Candidata Errónea)
                    </button>
                    <button
                      onClick={async () => {
                        const res = await onRunFuzz(prop.moduleId);
                        if (res) {
                          setFuzzResults((prev) => ({
                            ...prev,
                            [prop.moduleId]: { passed: res.passed, summary: `${res.candidateLabel}: ${res.summary}` },
                          }));
                        }
                      }}
                      disabled={busyAction !== null}
                      className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md whitespace-nowrap flex items-center gap-1 cursor-pointer"
                    >
                      <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" /> Fuzzing Contrato
                    </button>
                    {prop.candidateVersionId && (
                      <button
                        onClick={() => onOpenComparator(prop.id)}
                        className="px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md whitespace-nowrap cursor-pointer"
                      >
                        Ver en Comparador
                      </button>
                    )}
                  </div>
                </div>
                {fuzzResults[prop.moduleId] && (
                  <div
                    className={`p-2.5 text-xs rounded border ${
                      fuzzResults[prop.moduleId].passed
                        ? 'border-emerald-500/40 bg-emerald-50/40 dark:bg-emerald-950/20 text-emerald-700 dark:text-emerald-300'
                        : 'border-red-500/40 bg-red-50/40 dark:bg-red-950/20 text-red-700 dark:text-red-300'
                    }`}
                  >
                    {fuzzResults[prop.moduleId].summary}
                  </div>
                )}
              </div>
            );
          })
        )}
      </section>
    </div>
  );
};
