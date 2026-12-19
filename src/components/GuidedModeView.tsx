import { ArrowRight, CheckCircle2, Globe, GitBranch, Sparkles, Zap } from 'lucide-react';
import { useState } from 'react';
import type { ProjectRecord } from '../types.ts';

interface GuidedModeViewProps {
  activeProject: ProjectRecord;
  busyAction: string | null;
  onRunProfile: (runs?: number) => Promise<void>;
  onRunWebOptimizer: () => Promise<void>;
  onOpenAutoinstall: () => void;
  onOpenSiteAudit: () => void;
  onSwitchToAdvanced: (targetView?: string) => void;
}

export function GuidedModeView({
  activeProject,
  busyAction,
  onRunProfile,
  onRunWebOptimizer,
  onOpenAutoinstall,
  onOpenSiteAudit,
  onSwitchToAdvanced,
}: GuidedModeViewProps) {
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [goal, setGoal] = useState<'web' | 'github' | 'code' | null>(null);

  const webReport = activeProject.webReport;
  const measuredModules = activeProject.modules.filter((m) => m.lastAvgMs !== null).length;

  return (
    <div className="max-w-5xl mx-auto space-y-8">
      <div className="space-y-2">
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Modo Guiado · Mismo motor real que Modo Avanzado · Paso {step} de 3
        </p>
        <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900 dark:text-white text-balance">
          ¿Qué quieres mejorar hoy?
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-300 max-w-2xl leading-relaxed">
          Elige un objetivo y NOVA te guiará con pasos claros, mostrando siempre qué va a cambiar y qué datos fueron medidos realmente antes de aplicar nada.
        </p>
      </div>

      {/* Step 1: Goal Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <button
          type="button"
          onClick={() => {
            setGoal('web');
            setStep(2);
          }}
          className={`text-left p-6 rounded-xl border transition-colors cursor-pointer ${
            goal === 'web'
              ? 'border-blue-600 bg-blue-50/40 dark:bg-blue-950/20'
              : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] hover:border-slate-300 dark:hover:border-slate-700'
          }`}
        >
          <Globe className="w-5 h-5 text-blue-600 dark:text-blue-400 mb-4" />
          <h2 className="font-display font-semibold text-base text-slate-900 dark:text-white">
            Acelerar una página web
          </h2>
          <p className="mt-2 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Pega una URL pública o usa el proyecto actual para medir peso, imágenes, cabeceras y descargar una versión optimizada.
          </p>
          <div className="mt-4 inline-flex items-center gap-1.5 text-xs font-medium text-blue-600 dark:text-blue-400">
            Empezar paso a paso <ArrowRight className="w-3.5 h-3.5" />
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            setGoal('github');
            setStep(2);
          }}
          className={`text-left p-6 rounded-xl border transition-colors cursor-pointer ${
            goal === 'github'
              ? 'border-blue-600 bg-blue-50/40 dark:bg-blue-950/20'
              : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] hover:border-slate-300 dark:hover:border-slate-700'
          }`}
        >
          <GitBranch className="w-5 h-5 text-blue-600 dark:text-blue-400 mb-4" />
          <h2 className="font-display font-semibold text-base text-slate-900 dark:text-white">
            Instalar NOVA en mi GitHub
          </h2>
          <p className="mt-2 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Crea un fork, conecta un repositorio existente o inicia desde plantilla con permisos mínimos y ejecución autónoma en GitHub Actions.
          </p>
          <div className="mt-4 inline-flex items-center gap-1.5 text-xs font-medium text-blue-600 dark:text-blue-400">
            Configurar adopción <ArrowRight className="w-3.5 h-3.5" />
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            setGoal('code');
            setStep(2);
          }}
          className={`text-left p-6 rounded-xl border transition-colors cursor-pointer ${
            goal === 'code'
              ? 'border-blue-600 bg-blue-50/40 dark:bg-blue-950/20'
              : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] hover:border-slate-300 dark:hover:border-slate-700'
          }`}
        >
          <Zap className="w-5 h-5 text-blue-600 dark:text-blue-400 mb-4" />
          <h2 className="font-display font-semibold text-base text-slate-900 dark:text-white">
            Optimizar mi código actual
          </h2>
          <p className="mt-2 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            Mide tus funciones reales, detecta cuellos de botella y aplica mejoras seguras reversibles dentro del entorno aislado.
          </p>
          <div className="mt-4 inline-flex items-center gap-1.5 text-xs font-medium text-blue-600 dark:text-blue-400">
            Ejecutar diagnóstico <ArrowRight className="w-3.5 h-3.5" />
          </div>
        </button>
      </div>

      {/* Step 2 & 3: Actionable Guided Workspace */}
      {step >= 2 && goal && (
        <section className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-display font-semibold text-lg text-slate-900 dark:text-white">
                {goal === 'web'
                  ? 'Paso 2: Mide y optimiza tu sitio web'
                  : goal === 'github'
                    ? 'Paso 2: Prepara tu repositorio de GitHub'
                    : 'Paso 2: Diagnóstico real del proyecto activo'}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                Proyecto activo: {activeProject.name} · Módulos medidos: {measuredModules}/{activeProject.modules.length}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setStep(3)}
              className="px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-md text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
            >
              Ver resumen y siguientes pasos
            </button>
          </div>

          {goal === 'web' && (
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={onOpenSiteAudit}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md cursor-pointer whitespace-nowrap"
              >
                Analizar una URL externa (seguro)
              </button>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => void onRunWebOptimizer()}
                className="px-4 py-2 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-md text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                {busyAction === 'web-opt' ? 'Optimizando...' : 'Optimizar activos locales (WebP + minificación)'}
              </button>
              {webReport && (
                <span className="text-xs text-emerald-700 dark:text-emerald-400 font-mono tabular-nums inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Medido: {webReport.totalOriginalBytes} B → {webReport.totalOptimizedBytes} B (-{webReport.totalSavingsPercent}%)
                </span>
              )}
            </div>
          )}

          {goal === 'github' && (
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={onOpenAutoinstall}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md cursor-pointer whitespace-nowrap"
              >
                Abrir asistente NOVA UNIVERSAL AUTOINSTALL
              </button>
              <button
                type="button"
                onClick={onOpenSiteAudit}
                className="px-4 py-2 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-md text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
              >
                Ver kits para 8 plataformas (sin login)
              </button>
            </div>
          )}

          {goal === 'code' && (
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => void onRunProfile(3)}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                {busyAction === 'profile' ? 'Midiendo...' : 'Ejecutar diagnóstico real (3 iteraciones)'}
              </button>
              <button
                type="button"
                onClick={() => onSwitchToAdvanced('optimizaciones')}
                className="px-4 py-2 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-md text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
              >
                Revisar propuestas de optimización
              </button>
            </div>
          )}

          {step === 3 && (
            <div className="pt-4 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
              <div>
                <p className="font-medium text-slate-900 dark:text-white">Seguridad activa</p>
                <p className="text-slate-500 dark:text-slate-400 mt-1">
                  Los originales se conservan siempre y cada auditoría queda registrada en cadena hash SHA-256.
                </p>
              </div>
              <div>
                <p className="font-medium text-slate-900 dark:text-white">Sin dependencia obligatoria</p>
                <p className="text-slate-500 dark:text-slate-400 mt-1">
                  Puedes exportar workflows para que tu proyecto corra autónomamente en tus GitHub Actions.
                </p>
              </div>
              <div>
                <p className="font-medium text-slate-900 dark:text-white">Control avanzado disponible</p>
                <button
                  type="button"
                  onClick={() => onSwitchToAdvanced('inicio')}
                  className="mt-1 inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                >
                  Cambiar a Modo Avanzado <Sparkles className="w-3 h-3" />
                </button>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
