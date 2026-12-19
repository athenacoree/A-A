import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  FolderGit2,
  GitBranch,
  GitCompare,
  Globe,
  History,
  KeyRound,
  LayoutDashboard,
  Lock,
  Menu,
  Moon,
  Play,
  Rocket,
  Shield,
  SlidersHorizontal,
  Sun,
  Unlock,
  X,
  Zap,
} from 'lucide-react';
import { AutoinstallView, OperationsSuiteView, PlatformsAndAuditView } from './components/AutoinstallAndOps.tsx';
import { CompareDeployHistory } from './components/CompareDeployHistory.tsx';
import { GuidedModeView } from './components/GuidedModeView.tsx';
import { OverviewAndTurbo } from './components/OverviewAndTurbo.tsx';
import { ProfilerAndOptimize } from './components/ProfilerAndOptimize.tsx';
import { ProjectsAndArch } from './components/ProjectsAndArch.tsx';
import type {
  AuditEntry,
  AuthStatus,
  CodeSecurityFinding,
  ConsoleCommandResult,
  LanguageWeights,
  NetworkProbeResult,
  OptimizationProposal,
  ProfilerSample,
  ProjectRecord,
  SystemOverview,
  TurboLayerState,
} from './types.ts';

type NavView =
  | 'inicio'
  | 'turbo'
  | 'proyectos'
  | 'arquitectura'
  | 'rendimiento'
  | 'optimizaciones'
  | 'comparador'
  | 'despliegues'
  | 'historial'
  | 'seguridad'
  | 'autoinstall'
  | 'plataformas'
  | 'operaciones';

const NAV_ITEMS: Array<{ id: NavView; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'inicio', label: 'Inicio', icon: LayoutDashboard },
  { id: 'turbo', label: 'A!!A TURBO', icon: Zap },
  { id: 'proyectos', label: 'Proyectos', icon: FolderGit2 },
  { id: 'arquitectura', label: 'Arquitectura', icon: GitBranch },
  { id: 'rendimiento', label: 'Rendimiento', icon: Activity },
  { id: 'optimizaciones', label: 'Optimizaciones', icon: Cpu },
  { id: 'comparador', label: 'Comparador', icon: GitCompare },
  { id: 'despliegues', label: 'Despliegues', icon: Rocket },
  { id: 'historial', label: 'Historial', icon: History },
  { id: 'seguridad', label: 'Lenguajes y Seguridad', icon: Shield },
  { id: 'autoinstall', label: 'Autoinstall GitHub', icon: GitBranch },
  { id: 'plataformas', label: 'Web y Plataformas', icon: Globe },
  { id: 'operaciones', label: 'Benchmark y Ops', icon: SlidersHorizontal },
];

export default function App() {
  const [view, setView] = useState<NavView>('inicio');
  const [uiMode, setUiMode] = useState<'guiado' | 'avanzado'>(() => {
    try {
      return window.localStorage.getItem('nova_ui_mode') === 'guiado' ? 'guiado' : 'avanzado';
    } catch {
      return 'avanzado';
    }
  });
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [dark, setDark] = useState(true);

  const toggleUiMode = (next: 'guiado' | 'avanzado') => {
    setUiMode(next);
    try {
      window.localStorage.setItem('nova_ui_mode', next);
    } catch {
      // Ignore storage restrictions
    }
  };

  const [overview, setOverview] = useState<SystemOverview | null>(null);
  const [projects, setProjects] = useState<ProjectRecord[]>([]);
  const [activeProjectId, setActiveProjectId] = useState<string>('py-commerce-engine');
  const [samples, setSamples] = useState<ProfilerSample[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [selectedProposalId, setSelectedProposalId] = useState<string | null>(null);

  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  // Admin session stored strictly in React memory (never persisted to localStorage/sessionStorage)
  const [adminToken, setAdminToken] = useState<string>('');
  const [authStatus, setAuthStatus] = useState<AuthStatus>({
    initialized: true,
    authenticated: false,
    source: 'unconfigured',
  });
  const [showAuthModal, setShowAuthModal] = useState(false);
  const [authPasscode, setAuthPasscode] = useState('');
  const [authBootstrapToken, setAuthBootstrapToken] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (dark) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [dark]);

  const authFetch = useCallback(
    async (url: string, init?: RequestInit): Promise<Response> => {
      const headers = new Headers(init?.headers || {});
      if (adminToken) headers.set('Authorization', `Bearer ${adminToken}`);
      const res = await fetch(url, { ...init, headers });
      if (res.status === 401) {
        setAdminToken('');
        setAuthStatus((prev) => ({ ...prev, authenticated: false }));
        setShowAuthModal(true);
      }
      return res;
    },
    [adminToken],
  );

  const refreshData = useCallback(async (targetProjectId?: string) => {
    try {
      const authHeaders: Record<string, string> = adminToken
        ? { Authorization: `Bearer ${adminToken}` }
        : {};
      const [ovRes, prRes, authRes] = await Promise.all([
        fetch('/api/overview', { headers: authHeaders }),
        fetch('/api/projects', { headers: authHeaders }),
        fetch('/api/auth/status', { headers: authHeaders }),
      ]);
      const ovData = (await ovRes.json()) as SystemOverview;
      setOverview(ovData);

      if (authRes.ok) {
        const aData = (await authRes.json()) as AuthStatus;
        setAuthStatus(aData);
      }

      if (prRes.status === 401) {
        setProjects([]);
        setSamples([]);
        setAuditLogs([]);
        return;
      }

      const prRaw = await prRes.json();
      const prData = Array.isArray(prRaw) ? (prRaw as ProjectRecord[]) : [];
      setProjects(prData);

      const chosenId =
        targetProjectId && prData.some((p) => p.id === targetProjectId)
          ? targetProjectId
          : prData.some((p) => p.id === activeProjectId)
            ? activeProjectId
            : prData[0]?.id;

      if (chosenId) {
        setActiveProjectId(chosenId);
        const detailRes = await fetch(`/api/projects/${chosenId}`, { headers: authHeaders });
        if (detailRes.ok) {
          const detail = (await detailRes.json()) as {
            project: ProjectRecord;
            profilerSamples: ProfilerSample[];
            auditLogs: AuditEntry[];
          };
          setSamples(detail.profilerSamples);
          setAuditLogs(detail.auditLogs);
        }
      }
    } catch (err) {
      setNotice({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Error cargando estado del servidor NOVA',
      });
    } finally {
      setLoading(false);
    }
  }, [activeProjectId, adminToken]);

  useEffect(() => {
    void refreshData();
  }, [refreshData]);

  const activeProject = projects.find((p) => p.id === activeProjectId) ?? projects[0] ?? null;

  const runAction = async <T,>(
    actionKey: string,
    fn: () => Promise<T>,
    successMsg?: string,
  ): Promise<T | null> => {
    setBusyAction(actionKey);
    setNotice(null);
    try {
      const result = await fn();
      if (successMsg) setNotice({ kind: 'ok', text: successMsg });
      return result;
    } catch (err) {
      setNotice({
        kind: 'error',
        text: err instanceof Error ? err.message : String(err),
      });
      return null;
    } finally {
      setBusyAction(null);
    }
  };

  const handleSubmitAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    const endpoint = authStatus.initialized ? '/api/auth/login' : '/api/auth/setup';
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        authStatus.initialized
          ? { passcode: authPasscode }
          : { passcode: authPasscode, bootstrapToken: authBootstrapToken || undefined },
      ),
    });
    const data = (await res.json()) as { token?: string; status?: AuthStatus; error?: string };
    if (!res.ok || !data.token) {
      setAuthError(data.error || 'No se pudo autenticar.');
      return;
    }
    setAdminToken(data.token);
    if (data.status) setAuthStatus(data.status);
    setAuthPasscode('');
    setAuthBootstrapToken('');
    setShowAuthModal(false);
    setNotice({
      kind: 'ok',
      text: authStatus.initialized
        ? 'Sesión administrativa NOVA desbloqueada.'
        : 'Clave administrativa inicial configurada y sesión iniciada.',
    });
  };

  const handleLogoutAdmin = async () => {
    if (adminToken) {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminToken}` },
      }).catch(() => undefined);
    }
    setAdminToken('');
    setAuthStatus((prev) => ({ ...prev, authenticated: false }));
    setNotice({ kind: 'ok', text: 'Sesión administrativa bloqueada.' });
  };

  const handleRunProfile = async (runs = 3) => {
    if (!activeProject) return;
    await runAction(
      'profile',
      async () => {
        const res = await authFetch(`/api/projects/${activeProject.id}/profile`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ runs }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error ejecutando perfilado');
        await refreshData(activeProject.id);
      },
      `Perfilado real completado (${runs} iteraciones por módulo).`,
    );
  };

  const handleUpdateTurbo = async (patch: Partial<TurboLayerState>) => {
    if (!activeProject) return;
    await runAction('turbo-patch', async () => {
      const res = await authFetch(`/api/projects/${activeProject.id}/turbo`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ turboState: patch }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error((data as { error?: string }).error || 'No se pudo actualizar NOVA TURBO');
      }
      await refreshData(activeProject.id);
    });
  };

  const handleRunWebOptimizer = async (apply: boolean) => {
    if (!activeProject) return;
    await runAction(
      'web-opt',
      async () => {
        const res = await authFetch(`/api/projects/${activeProject.id}/web-optimizer`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ apply }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error optimizando assets frontend');
        await refreshData(activeProject.id);
      },
      apply
        ? 'Assets frontend optimizados (WebP, esbuild y Brotli).'
        : 'Auditoría frontend completada.',
    );
  };

  const handleClearCache = async () => {
    await runAction(
      'cache-clear',
      async () => {
        const res = await authFetch('/api/cache/clear', { method: 'POST' });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          throw new Error((data as { error?: string }).error || 'No se pudo vaciar la caché');
        }
        await refreshData(activeProject?.id);
      },
      'NOVA CACHE vaciada.',
    );
  };

  const handleRunHttpBench = async () => {
    if (!activeProject) return null;
    return runAction('http-bench', async () => {
      const res = await authFetch(`/api/projects/${activeProject.id}/turbo/http-bench`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error en benchmark HTTP');
      await refreshData(activeProject.id);
      return data;
    });
  };

  const handleProbeNetwork = async (url: string): Promise<NetworkProbeResult | null> => {
    return runAction('net-probe', async () => {
      const res = await authFetch('/api/network/probe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url,
          antiSsrf: activeProject?.turboState.shieldAntiSsrf ?? true,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error sondeando red');
      await refreshData(activeProject?.id);
      return data.result as NetworkProbeResult;
    });
  };

  const handleAnalyze = async () => {
    if (!activeProject) return;
    await runAction(
      'analyze',
      async () => {
        const res = await authFetch(`/api/projects/${activeProject.id}/analyze`, { method: 'POST' });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error analizando módulos');
        await refreshData(activeProject.id);
      },
      'Análisis determinista completado.',
    );
  };

  const handlePrepareProposal = async (
    proposalId: string,
    opts?: { useOptionalAi?: boolean; simulateRegressionTest?: boolean },
  ) => {
    if (!activeProject) return;
    await runAction(`prep:${proposalId}`, async () => {
      const res = await authFetch(
        `/api/projects/${activeProject.id}/proposals/${proposalId}/prepare`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(opts ?? {}),
        },
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error preparando versión candidata');
      setSelectedProposalId(proposalId);
      await refreshData(activeProject.id);
      const prop = data.proposal as OptimizationProposal;
      setNotice({
        kind: prop.status === 'validated' ? 'ok' : 'error',
        text: prop.validationSummary || 'Validación finalizada.',
      });
    });
  };

  const handleRunBatch = async (proposalIds: string[]) => {
    if (!activeProject) return null;
    return runAction(
      'batch',
      async () => {
        const res = await authFetch(`/api/projects/${activeProject.id}/proposals/batch`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ proposalIds }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error en lote paralelo');
        await refreshData(activeProject.id);
        return data;
      },
      'Lote multi-sección procesado respetando el grafo de conflictos.',
    );
  };

  const handleUpdateWeights = async (weights: Partial<LanguageWeights>) => {
    if (!activeProject) return;
    await runAction(
      'weights',
      async () => {
        const res = await authFetch(`/api/projects/${activeProject.id}/weights`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(weights),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error actualizando pesos de lenguaje');
        await refreshData(activeProject.id);
      },
      'Pesos de selección automática de lenguaje actualizados.',
    );
  };

  const handleRunPolicyCycle = async () => {
    if (!activeProject) return;
    await runAction('policy-cycle', async () => {
      const res = await authFetch(`/api/projects/${activeProject.id}/policy-cycle`, { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error ejecutando ciclo autónomo');
      await refreshData(activeProject.id);
      const s = data.summary as { promotedModules: string[]; webSavingsPercent: number };
      setNotice({
        kind: 'ok',
        text: `Ciclo autónomo completado: ${s.promotedModules.length} módulo(s) promovidos, Frontend -${s.webSavingsPercent}%.`,
      });
    });
  };

  const handleRunFuzz = async (moduleId: string) => {
    if (!activeProject) return null;
    return runAction(`fuzz:${moduleId}`, async () => {
      const res = await authFetch(`/api/projects/${activeProject.id}/modules/${moduleId}/fuzz`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error ejecutando fuzzing');
      await refreshData(activeProject.id);
      return data as {
        moduleName: string;
        candidateLabel: string;
        passed: boolean;
        summary: string;
      };
    });
  };

  const handleToggleDependency = async (depId: string) => {
    if (!activeProject) return;
    await runAction(
      `dep:${depId}`,
      async () => {
        const res = await authFetch(
          `/api/projects/${activeProject.id}/dependencies/${depId}/apply`,
          { method: 'POST' },
        );
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error((data as { error?: string }).error || 'Error actualizando dependencia');
        await refreshData(activeProject.id);
      },
      'Manifiesto de dependencias actualizado.',
    );
  };

  const handleDeployModule = async (
    moduleId: string,
    versionId: string,
    mode: 'active' | 'canary' | 'shadow',
    canaryPercent?: number,
  ) => {
    if (!activeProject) return null;
    return runAction(
      `deploy:${moduleId}`,
      async () => {
        const res = await authFetch(
          `/api/projects/${activeProject.id}/modules/${moduleId}/deploy`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ versionId, mode, canaryPercent }),
          },
        );
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error en despliegue');
        await refreshData(activeProject.id);
        return data;
      },
      mode === 'shadow'
        ? 'Prueba Shadow Traffic completada.'
        : mode === 'canary'
          ? `Tráfico Canary (${canaryPercent}%) activado.`
          : 'Versión promovida al 100% de tráfico.',
    );
  };

  const handleRollbackModule = async (moduleId: string, reason: string) => {
    if (!activeProject) return;
    await runAction(
      `rollback:${moduleId}`,
      async () => {
        const res = await authFetch(
          `/api/projects/${activeProject.id}/modules/${moduleId}/rollback`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ reason }),
          },
        );
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error ejecutando rollback');
        await refreshData(activeProject.id);
      },
      'Rollback instantáneo completado. Versión original restaurada.',
    );
  };

  const handleImportProject = async (payload: {
    name: string;
    description?: string;
    origin: 'imported_zip' | 'imported_local' | 'imported_files';
    zipBase64?: string;
    localPath?: string;
    files?: Array<{ relativePath: string; content: string }>;
  }) => {
    await runAction(
      'import',
      async () => {
        const res = await authFetch('/api/projects/import', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Error importando proyecto');
        await refreshData(data.id);
        setView('inicio');
      },
      'Proyecto importado y escaneado con éxito.',
    );
  };

  const handleDeleteProject = async (projectId: string) => {
    await runAction(
      `del:${projectId}`,
      async () => {
        const res = await authFetch(`/api/projects/${projectId}`, { method: 'DELETE' });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'No se pudo eliminar el proyecto');
        await refreshData('py-commerce-engine');
      },
      'Proyecto eliminado del registro y del disco local.',
    );
  };

  const handleUpdateSourceAndWatch = async (moduleId: string, sourceCode: string) => {
    if (!activeProject) return null;
    return runAction('watch', async () => {
      const res = await authFetch(
        `/api/projects/${activeProject.id}/modules/${moduleId}/update-source`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ sourceCode }),
        },
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error actualizando código');
      await refreshData(activeProject.id);
      return data as { message: string; autoRolledBack: boolean };
    });
  };

  const handleInvokeLiveModule = async (moduleId: string, invalidPayload = false) => {
    if (!activeProject) return null;
    return runAction(`invoke:${moduleId}`, async () => {
      const mod = activeProject.modules.find((m) => m.id === moduleId);
      const firstInput = mod?.contract.inputs[0];
      const badBody = firstInput
        ? { [firstInput.name]: firstInput.type === 'string' ? 12345 : 'PAYLOAD_TIPO_INVALIDO' }
        : { malformed: true };
      const headers = new Headers(invalidPayload ? { 'Content-Type': 'application/json' } : {});
      if (adminToken) headers.set('Authorization', `Bearer ${adminToken}`);
      const res = await fetch(`/api/projects/${activeProject.id}/invoke/${moduleId}`, {
        method: invalidPayload ? 'POST' : 'GET',
        headers,
        body: invalidPayload ? JSON.stringify(badBody) : undefined,
      });
      const data = await res.json();
      await refreshData(activeProject.id);
      if (!res.ok && !invalidPayload) throw new Error(data.error || 'Error invocando módulo');
      return { statusCode: res.status, ...data } as Record<string, unknown>;
    });
  };

  const handleRunSecurityScan = async (): Promise<CodeSecurityFinding[] | null> => {
    if (!activeProject) return null;
    return runAction('sec-scan', async () => {
      const res = await authFetch(`/api/projects/${activeProject.id}/security/scan`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error escaneando seguridad');
      await refreshData(activeProject.id);
      return data.findings as CodeSecurityFinding[];
    });
  };

  const handleExecConsole = async (command: string): Promise<ConsoleCommandResult | null> => {
    return runAction('console', async () => {
      const res = await authFetch('/api/console/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId: activeProject?.id, command }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error en consola');
      await refreshData(activeProject?.id);
      return data as ConsoleCommandResult;
    });
  };

  if (loading || !overview) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#0B1120] text-slate-600 dark:text-slate-300 text-sm">
        Inicializando A!!A, TURBO y adaptadores de runtime...
      </div>
    );
  }

  const currentNavLabel = NAV_ITEMS.find((n) => n.id === view)?.label ?? 'Inicio';

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      {/* Sidebar Navigation */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-white dark:bg-[#0F172A] border-r border-slate-200 dark:border-slate-800 flex flex-col transition-transform lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-14 px-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <span className="font-display font-bold text-lg tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0">
            A!!A
          </span>
          <button
            onClick={() => setMobileNavOpen(false)}
            className="lg:hidden p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white"
            aria-label="Cerrar navegación"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-3 border-b border-slate-200 dark:border-slate-800 space-y-2.5">
          <div>
            <label className="block text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1 px-1">
              Proyecto Activo
            </label>
            <select
              value={activeProject?.id || ''}
              disabled={!activeProject}
              onChange={(e) => void refreshData(e.target.value)}
              className="w-full px-2.5 py-1.5 text-xs font-medium bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 truncate disabled:opacity-60"
            >
              {activeProject ? (
                projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))
              ) : (
                <option value="">Inicia sesión para ver tus proyectos</option>
              )}
            </select>
          </div>
          <div className="grid grid-cols-2 gap-1 p-0.5 bg-slate-100 dark:bg-slate-900 rounded-md">
            <button
              type="button"
              onClick={() => toggleUiMode('guiado')}
              className={`px-2 py-1 text-[11px] font-medium rounded cursor-pointer whitespace-nowrap ${
                uiMode === 'guiado'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              Guiado
            </button>
            <button
              type="button"
              onClick={() => toggleUiMode('avanzado')}
              className={`px-2 py-1 text-[11px] font-medium rounded cursor-pointer whitespace-nowrap ${
                uiMode === 'avanzado'
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              Avanzado
            </button>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-0.5 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                onClick={() => {
                  setView(item.id);
                  setMobileNavOpen(false);
                }}
                className={`w-full flex items-center gap-2.5 px-3 py-2 text-sm rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-blue-600 text-white font-medium'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 space-y-2">
          <button
            type="button"
            onClick={() => (adminToken ? void handleLogoutAdmin() : setShowAuthModal(true))}
            className={`w-full px-2.5 py-1.5 rounded-md border text-xs font-medium flex items-center justify-between cursor-pointer ${
              adminToken
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                : 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
            }`}
          >
            <span className="flex items-center gap-1.5">
              {adminToken ? <Unlock className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
              {adminToken ? 'Admin Activo' : 'Admin Bloqueado'}
            </span>
            <span className="text-[11px] underline">
              {adminToken ? 'Bloquear' : authStatus.initialized ? 'Entrar' : 'Configurar'}
            </span>
          </button>
          <div>
            {activeProject?.turboState.aiOptionalEnabled
              ? 'Modo: Determinista + IA Opcional'
              : 'Modo: 100% Determinista'}
          </div>
          <div className="font-mono tabular-nums text-[11px]">
            Workers calientes: {overview.capabilities.workerPoolActiveCount}
          </div>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb on left, 1 theme toggle + 1 primary CTA on right */}
        <header className="h-14 px-6 bg-white dark:bg-[#0F172A] border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-1.5 text-slate-600 dark:text-slate-300"
              aria-label="Abrir navegación"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm text-slate-500 dark:text-slate-400 truncate">
              <span>Proyectos</span>
              <span className="mx-2">/</span>
              <span className="text-slate-700 dark:text-slate-200">
                {activeProject ? activeProject.name : 'Sesión bloqueada'}
              </span>
              <span className="mx-2">/</span>
              <span className="font-medium text-slate-900 dark:text-white">{currentNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={() => setDark((d) => !d)}
              className="p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md cursor-pointer"
              aria-label="Cambiar tema claro/oscuro"
              title="Cambiar tema"
            >
              {dark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
            <button
              onClick={() => (activeProject ? void handleRunProfile(3) : setShowAuthModal(true))}
              disabled={busyAction !== null}
              className="px-4 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-md flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {activeProject ? <Play className="w-3.5 h-3.5" /> : <Lock className="w-3.5 h-3.5" />}
              {!activeProject
                ? 'Desbloquear Panel'
                : busyAction === 'profile'
                  ? 'Midiendo...'
                  : 'Ejecutar Diagnóstico'}
            </button>
          </div>
        </header>

        {/* Feedback Banner */}
        {notice && (
          <div
            className={`px-6 py-2.5 text-xs border-b flex items-center justify-between ${
              notice.kind === 'error'
                ? 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-700 dark:text-red-300'
                : 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-900 text-emerald-700 dark:text-emerald-300'
            }`}
          >
            <span>{notice.text}</span>
            <button onClick={() => setNotice(null)} className="font-medium underline cursor-pointer">
              Cerrar
            </button>
          </div>
        )}

        {/* Active View Content */}
        <main className="flex-1 p-6 lg:p-8 max-w-7xl w-full mx-auto">
          {view === 'autoinstall' && (
            <AutoinstallView adminToken={adminToken} onRequireAuth={() => setShowAuthModal(true)} />
          )}

          {view === 'plataformas' && <PlatformsAndAuditView />}

          {view === 'operaciones' && (
            <OperationsSuiteView adminToken={adminToken} onRequireAuth={() => setShowAuthModal(true)} />
          )}

          {!activeProject &&
            view !== 'autoinstall' &&
            view !== 'plataformas' &&
            view !== 'operaciones' && (
              <section className="max-w-xl mx-auto mt-10 p-8 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] text-center space-y-4">
                <Lock className="w-8 h-8 mx-auto text-blue-600 dark:text-blue-400" />
                <h1 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                  {authStatus.initialized
                    ? 'Tus proyectos están protegidos'
                    : 'Configuración inicial requerida'}
                </h1>
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {authStatus.initialized
                    ? 'Por privacidad y aislamiento por propietario, el código fuente, versiones, diagnósticos e historial requieren autenticación administrativa. También puedes usar Autoinstall GitHub o Web y Plataformas directamente.'
                    : authStatus.setupBlockedReason ||
                      'Define la contraseña administrativa inicial (mínimo 8 caracteres) para desbloquear tu espacio privado en NOVA.'}
                </p>
                <div className="flex flex-wrap items-center justify-center gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowAuthModal(true)}
                    className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md cursor-pointer"
                  >
                    {authStatus.initialized ? 'Desbloquear proyectos' : 'Configurar acceso inicial'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setView('autoinstall')}
                    className="px-4 py-2 text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md cursor-pointer"
                  >
                    Abrir Autoinstall GitHub
                  </button>
                  <button
                    type="button"
                    onClick={() => setView('plataformas')}
                    className="px-4 py-2 text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md cursor-pointer"
                  >
                    Web y Plataformas
                  </button>
                </div>
              </section>
            )}

          {activeProject && uiMode === 'guiado' && view === 'inicio' && (
            <GuidedModeView
              activeProject={activeProject}
              busyAction={busyAction}
              onRunProfile={handleRunProfile}
              onRunWebOptimizer={() => handleRunWebOptimizer(false)}
              onOpenAutoinstall={() => setView('autoinstall')}
              onOpenSiteAudit={() => setView('plataformas')}
              onSwitchToAdvanced={(target) => {
                toggleUiMode('avanzado');
                if (target) setView(target as NavView);
              }}
            />
          )}

          {activeProject && ((uiMode === 'avanzado' && view === 'inicio') || view === 'turbo') && (
            <OverviewAndTurbo
              mode={view}
              project={activeProject}
              overview={overview}
              samples={samples}
              auditLogs={auditLogs}
              busyAction={busyAction}
              authToken={adminToken}
              onRequireAuth={() => setShowAuthModal(true)}
              onNavigate={(v) => setView(v as NavView)}
              onRunProfile={() => handleRunProfile(3)}
              onUpdateTurbo={handleUpdateTurbo}
              onRunWebOptimizer={handleRunWebOptimizer}
              onClearCache={handleClearCache}
              onRunHttpBench={handleRunHttpBench}
              onProbeNetwork={handleProbeNetwork}
              onRollbackModule={handleRollbackModule}
              onRefresh={() => refreshData(activeProject.id)}
            />
          )}

          {activeProject && (view === 'proyectos' || view === 'arquitectura') && (
            <ProjectsAndArch
              mode={view}
              projects={projects}
              activeProject={activeProject}
              busyAction={busyAction}
              authToken={adminToken}
              onRequireAuth={() => setShowAuthModal(true)}
              onSelectProject={(id) => void refreshData(id)}
              onImportProject={handleImportProject}
              onDeleteProject={handleDeleteProject}
              onUpdateSourceAndWatch={handleUpdateSourceAndWatch}
              onInvokeLiveModule={handleInvokeLiveModule}
            />
          )}

          {activeProject && (view === 'rendimiento' || view === 'optimizaciones') && (
            <ProfilerAndOptimize
              mode={view}
              project={activeProject}
              overview={overview}
              samples={samples}
              busyAction={busyAction}
              onRunProfile={handleRunProfile}
              onAnalyze={handleAnalyze}
              onPrepareProposal={handlePrepareProposal}
              onRunBatch={handleRunBatch}
              onToggleDependency={handleToggleDependency}
              onUpdateWeights={handleUpdateWeights}
              onRunPolicyCycle={handleRunPolicyCycle}
              onRunFuzz={handleRunFuzz}
              onOpenComparator={(propId) => {
                setSelectedProposalId(propId);
                setView('comparador');
              }}
            />
          )}

          {activeProject &&
            (view === 'comparador' ||
              view === 'despliegues' ||
              view === 'historial' ||
              view === 'seguridad') && (
            <CompareDeployHistory
              mode={view}
              project={activeProject}
              overview={overview}
              samples={samples}
              auditLogs={auditLogs}
              selectedProposalId={selectedProposalId}
              busyAction={busyAction}
              onSelectProposalId={setSelectedProposalId}
              onDeployModule={handleDeployModule}
              onRollbackModule={handleRollbackModule}
              onRunSecurityScan={handleRunSecurityScan}
              onExecConsole={handleExecConsole}
            />
          )}
        </main>
      </div>

      {/* Admin Authentication Modal (in-memory Bearer token) */}
      {showAuthModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-xs flex items-center justify-center p-4">
          <form
            onSubmit={handleSubmitAuth}
            className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4 shadow-xl"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-5 h-5 text-blue-500 shrink-0" />
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                    {authStatus.initialized
                      ? 'Desbloquear Administración NOVA'
                      : 'Configurar Clave Administrativa Inicial'}
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    {authStatus.initialized
                      ? 'Introduce la clave administrativa para acceder a tus proyectos, despliegues y archivos.'
                      : 'Primera ejecución: define una clave (mínimo 8 caracteres) para proteger las rutas administrativas.'}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setShowAuthModal(false);
                  setAuthError(null);
                }}
                className="p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {!authStatus.initialized && authStatus.publicSetupLocked && (
              <div className="p-3 text-xs bg-amber-50 dark:bg-amber-950/40 border border-amber-300 dark:border-amber-800 rounded-md text-amber-800 dark:text-amber-200">
                {authStatus.setupBlockedReason}
              </div>
            )}

            {!authStatus.initialized && authStatus.bootstrapTokenRequired && (
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Token de bootstrap (NOVA_BOOTSTRAP_TOKEN)
                </label>
                <input
                  type="password"
                  required
                  value={authBootstrapToken}
                  onChange={(e) => setAuthBootstrapToken(e.target.value)}
                  placeholder="Secreto configurado en el servidor"
                  className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-white"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Clave administrativa
              </label>
              <input
                type="password"
                required
                minLength={authStatus.initialized ? 1 : 8}
                autoFocus
                value={authPasscode}
                onChange={(e) => setAuthPasscode(e.target.value)}
                placeholder={authStatus.initialized ? '••••••••' : 'Mínimo 8 caracteres'}
                className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-white"
              />
            </div>

            {authError && (
              <div className="p-2.5 text-xs bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-md text-red-700 dark:text-red-300">
                {authError}
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => {
                  setShowAuthModal(false);
                  setAuthError(null);
                }}
                className="px-3.5 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={!authStatus.initialized && Boolean(authStatus.publicSetupLocked)}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-40 rounded-lg cursor-pointer"
              >
                {authStatus.initialized ? 'Desbloquear' : 'Guardar y Desbloquear'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
