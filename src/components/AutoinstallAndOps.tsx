import {
  Check,
  Copy,
  Download,
  ExternalLink,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';

// ---------------------------------------------------------------------------
// Shared helper types (aligned with server responses)
// ---------------------------------------------------------------------------

interface PermissionEntry {
  operation: string;
  label: string;
  githubAppPermissions: string[];
  oauthScopes: string[];
  level: string;
  whenDenied: string;
}

interface GithubStatusResp {
  configured: boolean;
  oauthAppReady?: boolean;
  githubAppReady?: boolean;
  githubAppPartialWarning?: string | null;
  templateRepo?: string | null;
  missingGithubAppEnvVars?: string[];
  authMode: string;
  callbackUrl: string;
  officialRepo: string;
  missingEnvVars: string[];
  vaultStatus: { mode: string; persistentEncryptionReady: boolean; notice: string };
  permissionMatrix: PermissionEntry[];
  connected: boolean;
  activeAccount: { connectionId: string; accountLogin: string; scopes: string[] } | null;
  connections: Array<{
    id: string;
    accountLogin: string;
    authMode: string;
    scopes: string[];
    status: string;
    storageMode: string;
    tokenAvailable: boolean;
    updatedAt: string;
  }>;
}

interface TransparencyPlanResp {
  detection: {
    detectedHost: string;
    verificationLevel: 'verificado' | 'probable' | 'desconocido';
    detectedStack: string;
    evidence: string[];
  };
  plan: {
    planId: string;
    planHash: string;
    mode: string;
    repoFullName: string;
    templateRepo?: string | null;
    templateSource?: string | null;
    executionTarget: string;
    filesToCreateOrUpdate: Array<{ path: string; reason: string; content: string; sha256: string }>;
    requiredPermissions: string[];
    requiredOAuthScopes: string[];
    backupStrategy: string;
    resourceEstimate: { dataKind: string; basis: string; estimatedCiMinutesPerRun: string; estimatedArtifactMb: string };
    whatItDoes: string[];
    whatItDoesNotDo: string[];
  };
}

function CopyBtn({ text, label = 'Copiar' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        void navigator.clipboard.writeText(text);
        setCopied(true);
        setTimeout(() => setCopied(false), 1600);
      }}
      className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 cursor-pointer whitespace-nowrap"
    >
      {copied ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
      {copied ? 'Copiado' : label}
    </button>
  );
}

// ---------------------------------------------------------------------------
// 1. NOVA UNIVERSAL AUTOINSTALL VIEW (Phases 2 & 3)
// ---------------------------------------------------------------------------

export function AutoinstallView({
  adminToken,
  onRequireAuth,
}: {
  adminToken: string;
  onRequireAuth: () => void;
}) {
  const [status, setStatus] = useState<GithubStatusResp | null>(null);
  const [mode, setMode] = useState<'fork' | 'existing_repo' | 'template_new'>('existing_repo');
  const [repoFullName, setRepoFullName] = useState('tu-usuario/mi-sitio');
  const [templateRepo, setTemplateRepo] = useState('');
  const [sampleFiles, setSampleFiles] = useState('index.html, vite.config.ts, .github/workflows/deploy.yml');
  const [includeWorkflow, setIncludeWorkflow] = useState(true);
  const [optimizeLevel, setOptimizeLevel] = useState<'analyze' | 'safe'>('safe');
  const [planData, setPlanData] = useState<TransparencyPlanResp | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: 'ok' | 'err'; text: string; url?: string | null; verifiedFiles?: string[]; stageLog?: Array<{ stage: string; ok: boolean; detail: string }> } | null>(null);
  const popupRef = useRef<Window | null>(null);

  const loadStatus = useCallback(async () => {
    const res = await fetch('/api/oauth/github/status', {
      credentials: 'include',
      headers: adminToken ? { Authorization: `Bearer ${adminToken}` } : {},
    });
    if (res.ok) setStatus((await res.json()) as GithubStatusResp);
  }, [adminToken]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      if (popupRef.current && event.source !== popupRef.current) return;
      const data = event.data as { type?: string; error?: string };
      if (data?.type === 'OAUTH_AUTH_SUCCESS') {
        setMessage({ kind: 'ok', text: 'Cuenta de GitHub conectada de forma segura.' });
        void loadStatus();
      } else if (data?.type === 'OAUTH_AUTH_ERROR') {
        setMessage({ kind: 'err', text: data.error || 'No se pudo completar la autorización de GitHub.' });
      }
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [loadStatus]);

  const handleConnectGithub = async (ops: string) => {
    setMessage(null);
    const res = await fetch(`/api/oauth/github/url?operations=${encodeURIComponent(ops)}`, {
      credentials: 'include',
    });
    const data = (await res.json()) as { url?: string; error?: string };
    if (!res.ok || !data.url) {
      setMessage({ kind: 'err', text: data.error || 'GitHub OAuth no está configurado en el servidor.' });
      return;
    }
    const win = window.open(data.url, 'nova_github_oauth', 'width=600,height=700');
    if (!win) {
      setMessage({ kind: 'err', text: 'El navegador bloqueó el popup. Permite ventanas emergentes para conectar GitHub.' });
      return;
    }
    popupRef.current = win;
    const poll = setInterval(() => {
      if (win.closed) {
        clearInterval(poll);
        void loadStatus();
      }
    }, 600);
  };

  const handleBuildPlan = async () => {
    setBusy(true);
    setConfirmed(false);
    setMessage(null);
    try {
      const files = sampleFiles
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch('/api/autoinstall/plan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          repoFullName: repoFullName.trim(),
          files,
          includeWorkflow,
          optimizeLevel,
          templateRepo: mode === 'template_new' && templateRepo.trim() ? templateRepo.trim() : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error generando plan');
      setPlanData(data as TransparencyPlanResp);
    } catch (err) {
      setMessage({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  const handleExecuteInstall = async () => {
    if (!planData || !confirmed) return;
    setBusy(true);
    setMessage(null);
    try {
      const files = sampleFiles
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch('/api/autoinstall/execute', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          ...(adminToken ? { Authorization: `Bearer ${adminToken}` } : {}),
        },
        body: JSON.stringify({
          connectionId: status?.activeAccount?.connectionId,
          mode,
          repoFullName: repoFullName.trim(),
          files,
          includeWorkflow,
          optimizeLevel,
          templateRepo: mode === 'template_new' && templateRepo.trim() ? templateRepo.trim() : undefined,
          userConfirmed: true,
          approvedPlanHash: planData.plan.planHash,
          idempotencyKey: `${repoFullName.trim()}:${planData.plan.planHash}`,
        }),
      });
      const data = (await res.json()) as {
        message?: string;
        prUrl?: string | null;
        error?: string;
        verifiedFiles?: string[];
        stageLog?: Array<{ stage: string; ok: boolean; detail: string }>;
      };
      if (res.status === 401 && !status?.connected) onRequireAuth();
      if (!res.ok) throw new Error(data.error || 'Error ejecutando instalación');
      setMessage({
        kind: 'ok',
        text: data.message || 'Instalación verificada.',
        url: data.prUrl,
        verifiedFiles: data.verifiedFiles,
        stageLog: data.stageLog,
      });
      void loadStatus();
    } catch (err) {
      setMessage({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (connId: string) => {
    const res = await fetch(`/api/oauth/github/revoke/${connId}`, {
      method: 'POST',
      credentials: 'include',
      headers: adminToken ? { Authorization: `Bearer ${adminToken}` } : {},
    });
    const data = (await res.json()) as { note?: string };
    setMessage({ kind: 'ok', text: data.note || 'Conexión revocada.' });
    void loadStatus();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            NOVA UNIVERSAL AUTOINSTALL · Instalación inicial segura + operación autónoma en GitHub Actions
          </p>
          <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-white mt-1">
            Instalación Automática en GitHub
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void handleConnectGithub('read_repos')}
          className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md cursor-pointer whitespace-nowrap"
        >
          {status?.connected ? `Conectado: ${status.activeAccount?.accountLogin}` : 'Conectar con GitHub (permisos mínimos)'}
        </button>
      </div>

      {status && !status.configured && (
        <div className="p-4 rounded-lg border border-amber-300 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/30 text-xs text-amber-900 dark:text-amber-200 space-y-1">
          <p className="font-medium">Autorización OAuth de GitHub pendiente de configurar en el servidor</p>
          <p>
            Variables requeridas en el entorno del servidor: <span className="font-mono">{status.missingEnvVars.join(', ')}</span>.
            Callback configurado: <span className="font-mono">{status.callbackUrl}</span>.
          </p>
          <p>
            Mientras tanto puedes generar el plan de transparencia y copiar los workflows autónomos sin simular conexiones.
          </p>
        </div>
      )}

      {status?.githubAppPartialWarning && (
        <div className="p-3 rounded-lg border border-amber-300 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/30 text-xs text-amber-900 dark:text-amber-200">
          GitHub App incompleta: {status.githubAppPartialWarning}
        </div>
      )}

      {status && (
        <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] text-xs text-slate-600 dark:text-slate-300 flex flex-wrap gap-x-6 gap-y-1">
          <span>OAuth App: <strong>{status.oauthAppReady ? 'Lista' : 'Sin configurar'}</strong></span>
          <span>GitHub App (RS256 JWT): <strong>{status.githubAppReady ? 'Lista' : 'Sin clave privada'}</strong></span>
          <span>Bóveda: {status.vaultStatus.mode}</span>
        </div>
      )}

      {message && (
        <div
          className={`p-3 rounded-lg border text-xs space-y-2 ${
            message.kind === 'err'
              ? 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 text-red-700 dark:text-red-300'
              : 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-300'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>{message.text}</span>
            {message.url && (
              <a href={message.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 underline font-medium">
                Ver en GitHub <ExternalLink className="w-3 h-3" />
              </a>
            )}
          </div>
          {message.verifiedFiles && message.verifiedFiles.length > 0 && (
            <p className="font-mono text-[11px]">Archivos verificados vía API: {message.verifiedFiles.join(', ')}</p>
          )}
          {message.stageLog && message.stageLog.length > 0 && (
            <ul className="list-disc pl-4 text-[11px] space-y-0.5">
              {message.stageLog.map((s, idx) => (
                <li key={idx}>
                  [{s.ok ? 'OK' : 'ERR'}] <strong>{s.stage}</strong>: {s.detail}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Modalidad + Detección */}
      <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-4">
        <div className="flex flex-wrap items-center gap-2 p-1 bg-slate-100 dark:bg-slate-900 rounded-lg w-fit">
          {(
            [
              ['existing_repo', 'Repositorio existente (PR + respaldo)'],
              ['fork', 'Crear fork oficial'],
              ['template_new', 'Nuevo proyecto desde plantilla'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => {
                setMode(id);
                setPlanData(null);
                setConfirmed(false);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer whitespace-nowrap ${
                mode === id
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Repositorio (usuario/nombre)
            </label>
            <input
              value={repoFullName}
              onChange={(e) => setRepoFullName(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md"
              placeholder="usuario/mi-proyecto"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Archivos presentes para autodetección (si aún no conectas API)
            </label>
            <input
              value={sampleFiles}
              onChange={(e) => setSampleFiles(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md"
            />
          </div>
          {mode === 'template_new' && (
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Repositorio plantilla GitHub (opcional: owner/template-repo; vacío crea starter real)
              </label>
              <input
                value={templateRepo}
                onChange={(e) => setTemplateRepo(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md"
                placeholder={status?.templateRepo || 'owner/nova-starter-template (opcional)'}
              />
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-5 text-xs text-slate-700 dark:text-slate-300">
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input type="checkbox" checked={includeWorkflow} onChange={(e) => setIncludeWorkflow(e.target.checked)} />
            Incluir workflow autónomo (.github/workflows/nova-autonomous.yml)
          </label>
          <select
            value={optimizeLevel}
            onChange={(e) => setOptimizeLevel(e.target.value as 'analyze' | 'safe')}
            className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md"
          >
            <option value="safe">Nivel 2: Optimización segura</option>
            <option value="analyze">Nivel 1: Solo análisis (sin cambios)</option>
          </select>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleBuildPlan()}
            className="px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 hover:opacity-90 rounded-md cursor-pointer whitespace-nowrap"
          >
            Generar ficha de transparencia
          </button>
        </div>
      </section>

      {/* Mandatory Transparency Plan Gate */}
      {planData && (
        <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display font-semibold text-base text-slate-900 dark:text-white">
              Ficha Obligatoria de Transparencia
            </h2>
            <span className="text-xs font-mono text-slate-600 dark:text-slate-300">
              Alojamiento: {planData.detection.detectedHost} · Nivel: {planData.detection.verificationLevel} · Stack: {planData.detection.detectedStack}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="space-y-1.5">
              <p className="font-medium text-slate-900 dark:text-white">Qué hará</p>
              <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-300">
                {planData.plan.whatItDoes.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
            <div className="space-y-1.5">
              <p className="font-medium text-slate-900 dark:text-white">Qué NO hará</p>
              <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-300">
                {planData.plan.whatItDoesNotDo.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          </div>

          <div className="text-xs text-slate-600 dark:text-slate-300 space-y-1 pt-2 border-t border-slate-200 dark:border-slate-800">
            <p>
              <strong>Permisos necesarios:</strong> {planData.plan.requiredPermissions.join(', ')} (OAuth:{' '}
              <span className="font-mono">{planData.plan.requiredOAuthScopes.join(', ')}</span>)
            </p>
            <p>
              <strong>Ejecución posterior:</strong> GitHub Actions del propio usuario (autónomo, sin depender de un servidor central).
            </p>
            <p>
              <strong>Recursos (Estimación):</strong> {planData.plan.resourceEstimate.estimatedCiMinutesPerRun} ·{' '}
              {planData.plan.resourceEstimate.estimatedArtifactMb} — {planData.plan.resourceEstimate.basis}
            </p>
            <p>
              <strong>Respaldo:</strong> {planData.plan.backupStrategy}
            </p>
            <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
              Hash del plan confirmado (approvedPlanHash): {planData.plan.planHash.slice(0, 24)}…
            </p>
          </div>

          <div className="space-y-3">
            {planData.plan.filesToCreateOrUpdate.map((f) => (
              <div key={f.path} className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-3 py-2 bg-slate-50 dark:bg-slate-900 flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-slate-800 dark:text-slate-200">{f.path}</span>
                  <CopyBtn text={f.content} />
                </div>
                <pre className="p-3 text-[11px] font-mono overflow-x-auto max-h-48 text-slate-700 dark:text-slate-300">
                  {f.content}
                </pre>
              </div>
            ))}
          </div>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-slate-800 dark:text-slate-200 cursor-pointer">
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
              Revisé los archivos, permisos, respaldo y lugar de ejecución. Confirmo continuar.
            </label>
            <div className="flex items-center gap-2">
              {status?.configured && !status?.connected && (
                <button
                  type="button"
                  onClick={() => void handleConnectGithub(includeWorkflow ? 'read_repos,write_pr,write_workflows' : 'read_repos,write_pr')}
                  className="px-3 py-1.5 text-xs font-medium border border-blue-600 text-blue-600 dark:text-blue-400 rounded-md cursor-pointer whitespace-nowrap"
                >
                  Ampliar permisos en GitHub
                </button>
              )}
              <button
                type="button"
                disabled={!confirmed || busy || !status?.connected}
                onClick={() => void handleExecuteInstall()}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-40 rounded-md cursor-pointer whitespace-nowrap"
              >
                {busy ? 'Ejecutando...' : 'Ejecutar instalación verificada'}
              </button>
            </div>
          </div>
        </section>
      )}

      {/* Permission Matrix */}
      {status && (
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <h2 className="font-display font-semibold text-sm text-slate-900 dark:text-white">
              Matriz de Permisos Mínimos de GitHub
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 dark:bg-slate-900 text-slate-500 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Operación</th>
                  <th className="px-4 py-2.5 font-medium">GitHub App</th>
                  <th className="px-4 py-2.5 font-medium">OAuth App</th>
                  <th className="px-4 py-2.5 font-medium">Si se deniega</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {status.permissionMatrix.map((row) => (
                  <tr key={row.operation}>
                    <td className="px-4 py-2.5 text-slate-900 dark:text-slate-100">{row.label}</td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                      {row.githubAppPermissions.join(', ')}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                      {row.oauthScopes.join(', ') || 'Ninguno'}
                    </td>
                    <td className="px-4 py-2.5 text-slate-500 dark:text-slate-400">{row.whenDenied}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Active Connections */}
      {status && status.connections.length > 0 && (
        <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-3">
          <h2 className="font-display font-semibold text-sm text-slate-900 dark:text-white">Conexiones registradas</h2>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
            {status.connections.map((c) => (
              <div key={c.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                <div className="text-slate-700 dark:text-slate-200">
                  <span className="font-medium">{c.accountLogin}</span> · {c.authMode} · {c.status} · {c.storageMode} · scopes:{' '}
                  <span className="font-mono">{c.scopes.join(', ')}</span>
                </div>
                {c.status === 'active' && (
                  <button
                    type="button"
                    onClick={() => void handleRevoke(c.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] border border-red-300 dark:border-red-900 text-red-700 dark:text-red-300 rounded cursor-pointer"
                  >
                    <Trash2 className="w-3 h-3" /> Revocar
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2. 8-PLATFORM KIT & HARDENED EXTERNAL SITE AUDITOR (Phase 4)
// ---------------------------------------------------------------------------

export function PlatformsAndAuditView() {
  const [url, setUrl] = useState('https://example.com');
  const [level, setLevel] = useState<'analyze' | 'safe' | 'advanced'>('safe');
  const [auditing, setAuditing] = useState(false);
  const [auditErr, setAuditErr] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<{
    id: string;
    finalUrl: string;
    totalBytes: number;
    potentialSavingsBytes: number;
    hostingTier: string;
    detectedHost: string;
    optimizationScopeNote: string;
    warnings: string[];
    analyzedResources: Array<{ url: string; type: string; statusCode: number; bytes: number }>;
    skippedResources: Array<{ url: string; type: string; reason: string }>;
    failedResources: Array<{ url: string; type: string; reason: string }>;
    measured: {
      statusCode: number;
      ttfbMs: number;
      totalMs: number;
      rawHtmlBytes: number;
      optimizedHtmlBytes: number;
      compressionHeader: string | null;
      subresourcesDetected: number;
      securityHeadersMissing: string[];
    };
    estimates: { note: string };
    findings: Array<{ severity: string; title: string; detail: string; scope: string }>;
    downloadToken: string | null;
    downloadExpiresAt: string | null;
  } | null>(null);

  const [capabilities, setCapabilities] = useState<
    Array<{
      id: string;
      label: string;
      detect: string;
      generateConfig: string;
      installFiles: string;
      deploy: string;
      verify: string;
      manualOrPermissionRequired: string;
    }>
  >([]);
  const [bundles, setBundles] = useState<
    Array<{
      platform: string;
      label: string;
      files: Array<{ path: string; content: string; syntaxValid: boolean; scope: string }>;
      manualSteps: string[];
      deployLimitation: string;
    }>
  >([]);
  const [selectedPlatform, setSelectedPlatform] = useState('github_pages');

  useEffect(() => {
    void fetch('/api/platforms/bundles?stack=vite_react&name=nova-site')
      .then((r) => r.json())
      .then((d) => {
        setCapabilities(d.capabilities || []);
        setBundles(d.bundles || []);
      })
      .catch(() => undefined);
  }, []);

  const handleAuditSite = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuditing(true);
    setAuditErr(null);
    setAuditResult(null);
    try {
      const res = await fetch('/api/public-audit/site', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, level }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'No se pudo auditar la URL.');
      setAuditResult(data);
    } catch (err) {
      setAuditErr(err instanceof Error ? err.message : String(err));
    } finally {
      setAuditing(false);
    }
  };

  const activeBundle = bundles.find((b) => b.platform === selectedPlatform) ?? bundles[0];

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Auditoría segura anti-SSRF con ZIP temporal (TTL 15 min) · Integraciones multiplataforma reales
        </p>
        <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-white mt-1">
          Auditoría de Sitios Externos y 8 Plataformas
        </h1>
      </div>

      {/* External Static Site Auditor */}
      <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-4">
        <form onSubmit={(e) => void handleAuditSite(e)} className="flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[240px]">
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              URL pública estática (https://...)
            </label>
            <input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md"
              placeholder="https://tu-sitio.github.io"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">Nivel</label>
            <select
              value={level}
              onChange={(e) => setLevel(e.target.value as 'analyze' | 'safe' | 'advanced')}
              className="px-3 py-2 text-xs bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md"
            >
              <option value="analyze">1. Análisis sin cambios</option>
              <option value="safe">2. Optimización segura + ZIP</option>
              <option value="advanced">3. Avanzada (HTML) + ZIP</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={auditing}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-md cursor-pointer whitespace-nowrap"
          >
            {auditing ? 'Analizando...' : 'Analizar página real'}
          </button>
        </form>

        {auditErr && (
          <p className="text-xs text-red-600 dark:text-red-400 border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 rounded-md p-3">
            {auditErr}
          </p>
        )}

        {auditResult && (
          <div className="space-y-4 pt-3 border-t border-slate-200 dark:border-slate-800">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
              <div>
                <p className="text-slate-500 dark:text-slate-400">HTTP · Medido</p>
                <p className="font-mono tabular-nums text-base font-semibold text-slate-900 dark:text-white mt-0.5">
                  {auditResult.measured.statusCode}
                </p>
              </div>
              <div>
                <p className="text-slate-500 dark:text-slate-400">TTFB / Total · Medido</p>
                <p className="font-mono tabular-nums text-base font-semibold text-slate-900 dark:text-white mt-0.5">
                  {auditResult.measured.ttfbMs} / {auditResult.measured.totalMs} ms
                </p>
              </div>
              <div>
                <p className="text-slate-500 dark:text-slate-400">HTML raw → opt · Medido</p>
                <p className="font-mono tabular-nums text-base font-semibold text-slate-900 dark:text-white mt-0.5">
                  {auditResult.measured.rawHtmlBytes} → {auditResult.measured.optimizedHtmlBytes} B
                </p>
              </div>
              <div>
                <p className="text-slate-500 dark:text-slate-400">Subrecursos · Medido</p>
                <p className="font-mono tabular-nums text-base font-semibold text-slate-900 dark:text-white mt-0.5">
                  {auditResult.measured.subresourcesDetected}
                </p>
              </div>
            </div>

            <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-xs space-y-1">
              <p className="text-slate-700 dark:text-slate-200">
                <strong>Alojamiento:</strong> {auditResult.detectedHost} ({auditResult.hostingTier}) · <strong>Peso medido:</strong> {auditResult.totalBytes} B · <strong>Ahorro HTML:</strong> {auditResult.potentialSavingsBytes} B
              </p>
              <p className="text-amber-700 dark:text-amber-300">{auditResult.optimizationScopeNote}</p>
              <p className="text-slate-500 dark:text-slate-400">
                Subrecursos: {auditResult.analyzedResources?.length ?? 0} analizados · {auditResult.skippedResources?.length ?? 0} omitidos · {auditResult.failedResources?.length ?? 0} fallidos
              </p>
            </div>

            {auditResult.downloadToken && (
              <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg border border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/30 text-xs">
                <span className="text-emerald-800 dark:text-emerald-300">
                  Paquete optimizado listo (expira en 15 min: {new Date(auditResult.downloadExpiresAt!).toLocaleTimeString()}).
                </span>
                <a
                  href={`/api/public-audit/download/${auditResult.downloadToken}`}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-emerald-700 text-white rounded-md font-medium whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" /> Descargar ZIP
                </a>
              </div>
            )}

            <div className="space-y-2 text-xs">
              {auditResult.findings.map((f, i) => (
                <div key={i} className="p-2.5 rounded border border-slate-200 dark:border-slate-800 flex flex-wrap justify-between gap-2">
                  <div>
                    <span className="font-medium text-slate-900 dark:text-white">{f.title}</span>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">{f.detail}</p>
                  </div>
                  <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    {f.scope === 'hosting_managed' ? 'Depende del hosting' : 'Aplicable en código'}
                  </span>
                </div>
              ))}
              <p className="text-[11px] text-slate-500 dark:text-slate-400 pt-1">
                Estimación: {auditResult.estimates.note}
              </p>
            </div>
          </div>
        )}
      </section>

      {/* 8-Platform Bundle Generator */}
      <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-4">
        <div className="flex flex-wrap gap-1.5 p-1 bg-slate-100 dark:bg-slate-900 rounded-lg">
          {bundles.map((b) => (
            <button
              key={b.platform}
              type="button"
              onClick={() => setSelectedPlatform(b.platform)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer whitespace-nowrap ${
                selectedPlatform === b.platform
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {b.label}
            </button>
          ))}
        </div>

        {activeBundle && (
          <div className="space-y-4">
            <p className="text-xs text-slate-600 dark:text-slate-300">
              Limitación real: {activeBundle.deployLimitation}
            </p>
            {activeBundle.files.map((f) => (
              <div key={f.path} className="border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-3 py-2 bg-slate-50 dark:bg-slate-900 flex items-center justify-between text-xs">
                  <span className="font-mono text-slate-800 dark:text-slate-200">
                    {f.path} · {f.syntaxValid ? 'sintaxis válida' : 'error sintaxis'} · {f.scope === 'hosting_config' ? 'hosting' : 'código'}
                  </span>
                  <CopyBtn text={f.content} />
                </div>
                <pre className="p-3 text-[11px] font-mono overflow-x-auto max-h-56 text-slate-700 dark:text-slate-300">
                  {f.content}
                </pre>
              </div>
            ))}
            <div className="text-xs text-slate-600 dark:text-slate-300">
              <p className="font-medium text-slate-900 dark:text-white mb-1">Pasos manuales requeridos:</p>
              <ol className="list-decimal pl-4 space-y-1">
                {activeBundle.manualSteps.map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ol>
            </div>
          </div>
        )}
      </section>

      {/* Capability Matrix */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
          <h2 className="font-display font-semibold text-sm text-slate-900 dark:text-white">
            Matriz Real de Capacidades por Plataforma
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 dark:bg-slate-900 text-slate-500 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2 font-medium">Plataforma</th>
                <th className="px-4 py-2 font-medium">Detectar</th>
                <th className="px-4 py-2 font-medium">Generar</th>
                <th className="px-4 py-2 font-medium">Instalar</th>
                <th className="px-4 py-2 font-medium">Desplegar</th>
                <th className="px-4 py-2 font-medium">Verificar</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {capabilities.map((c) => (
                <tr key={c.id}>
                  <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-white whitespace-nowrap">{c.label}</td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">{c.detect}</td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">{c.generateConfig}</td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">{c.installFiles}</td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">{c.deploy}</td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">{c.verify}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 3. OPERATIONS SUITE: Benchmark · Security Monitor · Automation · Multi-Project (Phase 5)
// ---------------------------------------------------------------------------

export function OperationsSuiteView({
  adminToken,
  onRequireAuth,
}: {
  adminToken: string;
  onRequireAuth: () => void;
}) {
  const [tab, setTab] = useState<'benchmark' | 'security' | 'automation' | 'multiproject'>('benchmark');
  const [benchmarks, setBenchmarks] = useState<Array<{ id: string; label: string; phase: string; protocol: string; encoding: string; rawBytes: number; wireBytes: number; p50Ms: number; p95Ms: number; p99Ms: number; samplesCount: number; dataKind: string; createdAt: string }>>([]);
  const [benchSamples, setBenchSamples] = useState(15);
  const [benchTarget, setBenchTarget] = useState<'overview' | 'project_module' | 'preview_original' | 'preview_optimized'>('overview');
  const [secMonitor, setSecMonitor] = useState<{
    auditChain: { valid: boolean; totalEntries: number; reason: string | null };
    auditChainGuaranteeNote?: string;
    secretScannerLimitations?: Array<{ id: string; label: string; limitation: string }>;
    vaultStatus: { mode: string; notice: string };
    alerts: Array<{ severity: string; title: string; action: string }>;
  } | null>(null);
  const [tasks, setTasks] = useState<Array<{ id: string; name: string; executionTarget: string; cronExpr: string | null; enabled: boolean; lastStatus: string | null; lastMessage: string | null }>>([]);
  const [installations, setInstallations] = useState<Array<{ id: string; repoFullName: string; mode: string; executionMode: string; detectedHost: string; verificationLevel: string; installedVersion: string; lastStatus: string; prUrl: string | null }>>([]);
  const [backups, setBackups] = useState<Array<{ id: string; label: string; sizeBytes: number; sha256Checksum: string; recoveryVerified: boolean; recoveryDetails: string | null; createdAt: string }>>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const authHeaders = useCallback((): Record<string, string> => (adminToken ? { Authorization: `Bearer ${adminToken}` } : {}), [adminToken]);

  const loadTab = useCallback(async () => {
    if (!adminToken) return;
    if (tab === 'benchmark') {
      const r = await fetch('/api/benchmarks', { headers: authHeaders() });
      if (r.ok) setBenchmarks((await r.json()).runs || []);
    } else if (tab === 'security') {
      const r = await fetch('/api/security-monitor', { headers: authHeaders() });
      if (r.ok) setSecMonitor(await r.json());
    } else if (tab === 'automation') {
      const r = await fetch('/api/automation/tasks', { headers: authHeaders() });
      if (r.ok) setTasks((await r.json()).tasks || []);
    } else {
      const [ri, rb] = await Promise.all([
        fetch('/api/autoinstall/installations', { headers: authHeaders() }),
        fetch('/api/backups', { headers: authHeaders() }),
      ]);
      if (ri.ok) setInstallations((await ri.json()).installations || []);
      if (rb.ok) setBackups((await rb.json()).backups || []);
    }
  }, [adminToken, authHeaders, tab]);

  useEffect(() => {
    void loadTab();
  }, [loadTab]);

  if (!adminToken) {
    return (
      <div className="p-8 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] text-center space-y-3">
        <ShieldCheck className="w-7 h-7 mx-auto text-blue-600 dark:text-blue-400" />
        <h2 className="font-display font-semibold text-lg text-slate-900 dark:text-white">
          Acceso administrativo requerido
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
          Desbloquea la sesión administrativa para consultar benchmarks, monitor de seguridad, tareas automáticas, repositorios y backups verificados.
        </p>
        <button
          type="button"
          onClick={onRequireAuth}
          className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md cursor-pointer"
        >
          Desbloquear administración
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Métricas medidas reales · Integridad verificable · Recuperación probada
          </p>
          <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-white mt-1">
            Centro de Operaciones NOVA
          </h1>
        </div>
        <div className="flex flex-wrap gap-1 p-1 bg-slate-100 dark:bg-slate-900 rounded-lg">
          {(
            [
              ['benchmark', 'Benchmark'],
              ['security', 'Security Monitor'],
              ['automation', 'Automation'],
              ['multiproject', 'Multi-Project y Backups'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => {
                setTab(id);
                setMsg(null);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer whitespace-nowrap ${
                tab === id
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {msg && (
        <div className="p-3 rounded-lg border border-blue-200 dark:border-blue-900 bg-blue-50 dark:bg-blue-950/30 text-xs text-blue-800 dark:text-blue-200">
          {msg}
        </div>
      )}

      {tab === 'benchmark' && (
        <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display font-semibold text-sm text-slate-900 dark:text-white">
              NOVA Benchmark (datos estrictamente medidos)
            </h2>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={benchTarget}
                onChange={(e) => setBenchTarget(e.target.value as typeof benchTarget)}
                className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md"
              >
                <option value="overview">/api/overview</option>
                <option value="project_module">Módulo principal</option>
                <option value="preview_original">Preview original</option>
                <option value="preview_optimized">Preview optimizado</option>
              </select>
              <input
                type="number"
                min={5}
                max={50}
                value={benchSamples}
                onChange={(e) => setBenchSamples(Math.min(50, Math.max(5, Number(e.target.value) || 15)))}
                className="w-16 px-2 py-1.5 text-xs font-mono bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-md"
                title="Número de muestras (5-50)"
              />
              <button
                type="button"
                disabled={busy !== null}
                onClick={async () => {
                  setBusy('bench');
                  const r = await fetch('/api/benchmarks/run', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', ...authHeaders() },
                    body: JSON.stringify({
                      phase: 'snapshot',
                      samples: benchSamples,
                      target: benchTarget,
                    }),
                  });
                  if (r.ok) {
                    await loadTab();
                    setMsg(`Corrida real registrada (${benchSamples} muestras medidas en ${benchTarget}).`);
                  } else {
                    const err = await r.json().catch(() => ({}));
                    setMsg(err.error || 'Error ejecutando benchmark.');
                  }
                  setBusy(null);
                }}
                className="px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 rounded-md cursor-pointer whitespace-nowrap"
              >
                {busy === 'bench' ? 'Midiendo...' : 'Ejecutar benchmark real'}
              </button>
            </div>
          </div>
          {benchmarks.length === 0 ? (
            <p className="text-xs text-slate-500">Aún no hay corridas registradas. Pulsa «Ejecutar benchmark real».</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 dark:bg-slate-900 text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Etiqueta</th>
                    <th className="px-3 py-2">Tipo</th>
                    <th className="px-3 py-2">Protocolo</th>
                    <th className="px-3 py-2 text-right">Raw → Wire</th>
                    <th className="px-3 py-2 text-right">p50 / p95 / p99</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono tabular-nums">
                  {benchmarks.map((b) => (
                    <tr key={b.id}>
                      <td className="px-3 py-2 font-sans text-slate-900 dark:text-white">{b.label}</td>
                      <td className="px-3 py-2">{b.dataKind === 'measured' ? 'Medido' : 'Estimación'}</td>
                      <td className="px-3 py-2">{b.protocol} · {b.encoding}</td>
                      <td className="px-3 py-2 text-right">{b.rawBytes} → {b.wireBytes} B</td>
                      <td className="px-3 py-2 text-right">{b.p50Ms} / {b.p95Ms} / {b.p99Ms} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {tab === 'security' && secMonitor && (
        <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="font-display font-semibold text-sm text-slate-900 dark:text-white">
                NOVA Security Monitor
              </h2>
              <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                Cadena SHA-256: {secMonitor.auditChain.valid ? `Íntegra (${secMonitor.auditChain.totalEntries} registros)` : `ALTERADA: ${secMonitor.auditChain.reason}`} · Bóveda: {secMonitor.vaultStatus.mode}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void loadTab()}
              className="inline-flex items-center gap-1 px-3 py-1.5 border border-slate-200 dark:border-slate-700 rounded-md cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Re-verificar integridad
            </button>
          </div>
          <div className="space-y-2">
            {secMonitor.alerts.length === 0 ? (
              <p className="text-emerald-700 dark:text-emerald-400">Sin alertas activas.</p>
            ) : (
              secMonitor.alerts.map((a, i) => (
                <div key={i} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800">
                  <p className="font-medium text-slate-900 dark:text-white">[{a.severity}] {a.title}</p>
                  <p className="text-slate-500 dark:text-slate-400 mt-0.5">{a.action}</p>
                </div>
              ))
            )}
          </div>
          {secMonitor.auditChainGuaranteeNote && (
            <p className="p-3 rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/20 text-amber-800 dark:text-amber-200">
              {secMonitor.auditChainGuaranteeNote}
            </p>
          )}
          {secMonitor.secretScannerLimitations && secMonitor.secretScannerLimitations.length > 0 && (
            <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-1.5">
              <p className="font-medium text-slate-900 dark:text-white">Cobertura y limitaciones del escáner de secretos</p>
              <ul className="list-disc pl-4 space-y-1 text-slate-500 dark:text-slate-400">
                {secMonitor.secretScannerLimitations.map((item) => (
                  <li key={item.id}>
                    <strong className="text-slate-700 dark:text-slate-200">{item.label}:</strong> {item.limitation}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      {tab === 'automation' && (
        <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-3 text-xs">
          <h2 className="font-display font-semibold text-sm text-slate-900 dark:text-white">
            NOVA Automation (tareas locales sin solapamiento)
          </h2>
          {tasks.map((tk) => (
            <div key={tk.id} className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="font-medium text-slate-900 dark:text-white">
                  {tk.name} · <span className="font-mono text-slate-500">{tk.cronExpr || 'manual'}</span>
                </p>
                <p className="text-slate-500 dark:text-slate-400 mt-0.5">
                  {tk.lastMessage || 'Sin ejecuciones previas.'}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={async () => {
                    await fetch(`/api/automation/tasks/${tk.id}/toggle`, {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json', ...authHeaders() },
                      body: JSON.stringify({ enabled: !tk.enabled }),
                    });
                    await loadTab();
                  }}
                  className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded cursor-pointer"
                >
                  {tk.enabled ? 'Activa' : 'Pausada'}
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    const r = await fetch(`/api/automation/tasks/${tk.id}/run`, {
                      method: 'POST',
                      headers: authHeaders(),
                    });
                    const d = await r.json();
                    setMsg(d.message || 'Ejecutada.');
                    await loadTab();
                  }}
                  className="px-2.5 py-1 bg-blue-600 text-white rounded cursor-pointer"
                >
                  Ejecutar ahora
                </button>
              </div>
            </div>
          ))}
        </section>
      )}

      {tab === 'multiproject' && (
        <div className="space-y-5">
          <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-3 text-xs">
            <h2 className="font-display font-semibold text-sm text-slate-900 dark:text-white">
              NOVA Multi-Project (repositorios gestionados)
            </h2>
            {installations.length === 0 ? (
              <p className="text-slate-500">No hay instalaciones externas registradas todavía. Usa Autoinstall para conectar tu primer repositorio.</p>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {installations.map((inst) => (
                  <div key={inst.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-mono font-medium text-slate-900 dark:text-white">{inst.repoFullName}</span> · {inst.detectedHost} ({inst.verificationLevel}) · v{inst.installedVersion} · {inst.lastStatus}
                    </div>
                    {inst.prUrl && (
                      <a href={inst.prUrl} target="_blank" rel="noreferrer" className="text-blue-600 dark:text-blue-400 underline">
                        Ver en GitHub
                      </a>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] space-y-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-display font-semibold text-sm text-slate-900 dark:text-white">
                Backups SQLite y pruebas de recuperación
              </h2>
              <button
                type="button"
                onClick={async () => {
                  const r = await fetch('/api/backups/create', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', ...authHeaders() },
                    body: JSON.stringify({ label: `Snapshot ${new Date().toLocaleString()}` }),
                  });
                  if (r.ok) setMsg('Respaldo atómico creado.');
                  await loadTab();
                }}
                className="px-3 py-1.5 bg-blue-600 text-white rounded-md cursor-pointer"
              >
                Crear respaldo ahora
              </button>
            </div>
            {backups.length === 0 ? (
              <p className="text-slate-500">Sin respaldos creados todavía.</p>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {backups.map((b) => (
                  <div key={b.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="font-medium text-slate-900 dark:text-white">
                        {b.label} · {(b.sizeBytes / 1024).toFixed(1)} KB · SHA {b.sha256Checksum.slice(0, 12)}
                      </p>
                      <p className="text-slate-500 dark:text-slate-400">
                        {b.recoveryVerified ? `Recuperación verificada: ${b.recoveryDetails}` : 'Pendiente de prueba de restauración'}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={async () => {
                        const r = await fetch(`/api/backups/${b.id}/verify-recovery`, {
                          method: 'POST',
                          headers: authHeaders(),
                        });
                        const d = await r.json();
                        setMsg(d.details || 'Verificación completada.');
                        await loadTab();
                      }}
                      className="px-2.5 py-1 border border-slate-200 dark:border-slate-700 rounded cursor-pointer"
                    >
                      Probar restauración
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
