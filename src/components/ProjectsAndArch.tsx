import React, { useEffect, useState } from 'react';
import {
  FileText,
  FolderOpen,
  FolderUp,
  GitBranch,
  Play,
  RefreshCw,
  Save,
  ShieldAlert,
  Trash2,
  Upload,
} from 'lucide-react';
import type { ProjectRecord, WorkspaceFileEntry } from '../types.ts';

interface ProjectsAndArchProps {
  mode: 'proyectos' | 'arquitectura';
  projects: ProjectRecord[];
  activeProject: ProjectRecord;
  busyAction: string | null;
  authToken: string;
  onRequireAuth: () => void;
  onSelectProject: (id: string) => void;
  onImportProject: (payload: {
    name: string;
    description?: string;
    origin: 'imported_zip' | 'imported_local' | 'imported_files';
    zipBase64?: string;
    localPath?: string;
    files?: Array<{ relativePath: string; content: string }>;
  }) => Promise<void>;
  onDeleteProject: (projectId: string) => Promise<void>;
  onUpdateSourceAndWatch: (moduleId: string, sourceCode: string) => Promise<{
    message: string;
    autoRolledBack: boolean;
  } | null>;
  onInvokeLiveModule: (moduleId: string, invalidPayload?: boolean) => Promise<Record<string, unknown> | null>;
}

export const ProjectsAndArch: React.FC<ProjectsAndArchProps> = ({
  mode,
  projects,
  activeProject,
  busyAction,
  authToken,
  onRequireAuth,
  onSelectProject,
  onImportProject,
  onDeleteProject,
  onUpdateSourceAndWatch,
  onInvokeLiveModule,
}) => {
  const [importTab, setImportTab] = useState<'files' | 'zip' | 'local'>('files');
  const [projName, setProjName] = useState('');
  const [localPath, setLocalPath] = useState('');
  const [customFileName, setCustomFileName] = useState('app/processor.py');
  const [customCode, setCustomCode] = useState(`import json, sys

def compute(payload):
    values = payload.get("values", [])
    rounds = int(payload.get("rounds", 60))
    total = 0.0
    for r in range(rounds):
        for i, v in enumerate(values):
            total += float(v) * 1.05 + (i * 0.001)
    return {"score": round(total, 4), "count": len(values)}
`);
  const [customManifest, setCustomManifest] = useState(`fastapi==0.111.0\nrequests==2.27.1\njsonschema==4.17.0`);
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [folderFiles, setFolderFiles] = useState<Array<{ relativePath: string; content: string }>>([]);

  // Compatibility Watcher live source editor state
  const [editingModId, setEditingModId] = useState<string>(activeProject.modules[0]?.id ?? '');
  const selectedMod =
    activeProject.modules.find((m) => m.id === editingModId) ?? activeProject.modules[0];
  const originalVer =
    selectedMod?.versions.find((v) => v.strategy === 'original') ?? selectedMod?.versions[0];
  const [sourceDraft, setSourceDraft] = useState<string>(originalVer?.sourceCode ?? '');
  const [watchMessage, setWatchMessage] = useState<string | null>(null);
  const [liveOutput, setLiveOutput] = useState<Record<string, unknown> | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [wsFiles, setWsFiles] = useState<WorkspaceFileEntry[]>([]);
  const [openedFile, setOpenedFile] = useState<{ relativePath: string; language: string; content: string } | null>(null);

  const [filesLocked, setFilesLocked] = useState(false);

  useEffect(() => {
    if (!authToken) {
      setWsFiles([]);
      setOpenedFile(null);
      setFilesLocked(true);
      return;
    }
    fetch(`/api/projects/${activeProject.id}/files`, {
      headers: { Authorization: `Bearer ${authToken}` },
    })
      .then((r) => {
        if (r.status === 401) {
          setFilesLocked(true);
          return null;
        }
        setFilesLocked(false);
        return r.ok ? r.json() : null;
      })
      .then((d) => {
        if (d?.files) setWsFiles(d.files as WorkspaceFileEntry[]);
        setOpenedFile(null);
      })
      .catch(() => undefined);
  }, [activeProject.id, activeProject.updatedAt, authToken]);

  const handleOpenWorkspaceFile = async (relPath: string) => {
    if (!authToken) {
      onRequireAuth();
      return;
    }
    const res = await fetch(
      `/api/projects/${activeProject.id}/files/content?path=${encodeURIComponent(relPath)}`,
      { headers: { Authorization: `Bearer ${authToken}` } },
    );
    if (res.status === 401) {
      onRequireAuth();
      return;
    }
    if (res.ok) {
      setOpenedFile((await res.json()) as { relativePath: string; language: string; content: string });
    }
  };

  const handleSelectEditModule = (modId: string) => {
    setEditingModId(modId);
    const mod = activeProject.modules.find((m) => m.id === modId);
    const orig = mod?.versions.find((v) => v.strategy === 'original') ?? mod?.versions[0];
    setSourceDraft(orig?.sourceCode ?? '');
    setWatchMessage(null);
  };

  const handleFolderPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    if (!fileList) return;
    const loaded: Array<{ relativePath: string; content: string }> = [];
    for (let i = 0; i < Math.min(fileList.length, 40); i++) {
      const f = fileList[i];
      if (f.size > 512 * 1024) continue;
      if (/\.(py|js|ts|mjs|html|css|json|txt|toml|go|rs|cpp|h)$/i.test(f.name)) {
        const text = await f.text();
        loaded.push({
          relativePath: f.webkitRelativePath || f.name,
          content: text,
        });
      }
    }
    setFolderFiles(loaded);
    if (!projName && loaded[0]) {
      const rootFolder = loaded[0].relativePath.split('/')[0];
      if (rootFolder) setProjName(rootFolder);
    }
  };

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!projName.trim()) return;

    if (importTab === 'zip' && zipFile) {
      const reader = new FileReader();
      reader.onload = async () => {
        await onImportProject({
          name: projName.trim(),
          origin: 'imported_zip',
          zipBase64: String(reader.result || ''),
        });
        setProjName('');
        setZipFile(null);
      };
      reader.readAsDataURL(zipFile);
      return;
    }

    if (importTab === 'local') {
      await onImportProject({
        name: projName.trim(),
        origin: 'imported_local',
        localPath: localPath.trim(),
      });
      setProjName('');
      return;
    }

    const filesToSend =
      folderFiles.length > 0
        ? folderFiles
        : [
            { relativePath: customFileName.trim() || 'app/processor.py', content: customCode },
            { relativePath: 'requirements.txt', content: customManifest },
          ];
    await onImportProject({
      name: projName.trim(),
      origin: 'imported_files',
      files: filesToSend,
    });
    setProjName('');
    setFolderFiles([]);
  };

  if (mode === 'proyectos') {
    return (
      <div className="space-y-8">
        <header className="pb-6 border-b border-slate-200 dark:border-slate-800">
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-white">
            Proyectos e Importador Universal
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
            Importa proyectos reales existentes (ZIP, carpeta o ruta local) para escanear lenguajes, dependencias y módulos optimizables sin depender de demos internas.
          </p>
        </header>

        <section className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          {/* Existing Projects List */}
          <div className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Proyectos Registrados ({projects.length})
              </h2>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {projects.map((p) => {
                const isSelected = p.id === activeProject.id;
                return (
                  <div
                    key={p.id}
                    className={`p-5 transition-colors ${
                      isSelected ? 'bg-blue-50/60 dark:bg-blue-950/20' : ''
                    }`}
                  >
                    <div className="flex items-start justify-between gap-4">
                      <div>
                        <div className="font-semibold text-slate-900 dark:text-white">{p.name}</div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono">
                          Origen: {p.origin} · Lenguajes: {p.detectedLanguages.join(', ')} · Manifiestos: {p.manifests.join(', ') || 'ninguno'}
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-300 mt-2">
                          {p.description}
                        </p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          onClick={() => onSelectProject(p.id)}
                          className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 cursor-pointer ${
                            isSelected
                              ? 'bg-blue-600 text-white'
                              : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700'
                          }`}
                        >
                          {isSelected ? 'Proyecto Activo' : 'Seleccionar'}
                        </button>
                        {p.id !== 'py-commerce-engine' && (
                          confirmDeleteId === p.id ? (
                            <div className="flex items-center gap-1">
                              <button
                                onClick={() => {
                                  setConfirmDeleteId(null);
                                  void onDeleteProject(p.id);
                                }}
                                className="px-2.5 py-1.5 text-xs font-medium bg-red-600 text-white rounded-md cursor-pointer"
                              >
                                Confirmar
                              </button>
                              <button
                                onClick={() => setConfirmDeleteId(null)}
                                className="px-2 py-1.5 text-xs text-slate-500 cursor-pointer"
                              >
                                Cancelar
                              </button>
                            </div>
                          ) : (
                            <button
                              onClick={() => setConfirmDeleteId(p.id)}
                              title="Eliminar proyecto"
                              className="p-1.5 text-slate-400 hover:text-red-500 rounded cursor-pointer"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          )
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Universal Project Importer */}
          <form
            onSubmit={handleImportSubmit}
            className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-4"
          >
            <div className="flex items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                  <FolderUp className="w-4 h-4 text-blue-500" /> Importar Proyecto Existente
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Escanea Python, JS/TS, C++, Rust, Go, manifiestos y assets frontend automáticamente
                </p>
              </div>
            </div>

            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-lg w-fit">
              {(
                [
                  { id: 'files', label: 'Carpeta o Código' },
                  { id: 'zip', label: 'Archivo .ZIP' },
                  { id: 'local', label: 'Ruta en Servidor' },
                ] as const
              ).map((t) => (
                <button
                  type="button"
                  key={t.id}
                  onClick={() => setImportTab(t.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    importTab === t.id
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
                Nombre del Proyecto
              </label>
              <input
                type="text"
                required
                value={projName}
                onChange={(e) => setProjName(e.target.value)}
                placeholder="Ej. Mi Backend FastAPI / Analizador CSV"
                className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-white"
              />
            </div>

            {importTab === 'zip' && (
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
                  Subir archivo comprimido (.zip)
                </label>
                <input
                  type="file"
                  accept=".zip"
                  onChange={(e) => setZipFile(e.target.files?.[0] ?? null)}
                  className="block w-full text-xs text-slate-500 file:mr-3 file:py-2 file:px-3 file:rounded-md file:border-0 file:text-xs file:font-medium file:bg-blue-600 file:text-white hover:file:bg-blue-500"
                />
              </div>
            )}

            {importTab === 'local' && (
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
                  Ruta absoluta o relativa en el servidor
                </label>
                <input
                  type="text"
                  value={localPath}
                  onChange={(e) => setLocalPath(e.target.value)}
                  placeholder="/app/mi-proyecto"
                  className="w-full px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-white"
                />
              </div>
            )}

            {importTab === 'files' && (
              <div className="space-y-3">
                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">
                    Opción A: Seleccionar carpeta local desde tu navegador
                  </label>
                  <input
                    type="file"
                    multiple
                    webkitdirectory=""
                    onChange={handleFolderPick}
                    className="block w-full text-xs text-slate-500 file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border-0 file:text-xs file:font-medium file:bg-slate-200 dark:file:bg-slate-800 file:text-slate-800 dark:file:text-slate-200"
                  />
                  {folderFiles.length > 0 && (
                    <div className="mt-1 text-xs text-emerald-600 dark:text-emerald-400 font-mono">
                      {folderFiles.length} archivos cargados listos para escanear.
                    </div>
                  )}
                </div>

                {folderFiles.length === 0 && (
                  <>
                    <div className="text-xs text-slate-500">
                      Opción B: Pegar módulo Python/JS y manifiesto directo para crear e importar al instante:
                    </div>
                    <input
                      type="text"
                      value={customFileName}
                      onChange={(e) => setCustomFileName(e.target.value)}
                      className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md"
                    />
                    <textarea
                      rows={5}
                      value={customCode}
                      onChange={(e) => setCustomCode(e.target.value)}
                      className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md"
                    />
                    <textarea
                      rows={2}
                      value={customManifest}
                      onChange={(e) => setCustomManifest(e.target.value)}
                      placeholder="requirements.txt"
                      className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md"
                    />
                  </>
                )}
              </div>
            )}

            <button
              type="submit"
              disabled={busyAction !== null || !projName.trim()}
              className="px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg flex items-center gap-2 cursor-pointer"
            >
              <Upload className="w-4 h-4" />
              {busyAction === 'import' ? 'Importando y Escaneando...' : 'Importar y Analizar Proyecto'}
            </button>
          </form>
        </section>

        {/* Original Code Editor + Automatic Cross-Version Compatibility Watcher */}
        {selectedMod && (
          <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                  <RefreshCw className="w-4 h-4 text-blue-500" /> Vigía de Compatibilidad Automática Entre Versiones
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Edita el código Python original del proyecto para comprobar cómo NOVA detecta cambios, revalida módulos optimizados y revierte automáticamente si se rompe el contrato.
                </p>
              </div>
              <select
                value={selectedMod.id}
                onChange={(e) => handleSelectEditModule(e.target.value)}
                className="px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md"
              >
                {activeProject.modules.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.name} ({m.filePath})
                  </option>
                ))}
              </select>
            </div>

            <textarea
              rows={9}
              value={sourceDraft}
              onChange={(e) => setSourceDraft(e.target.value)}
              className="w-full px-3 py-2.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
            />

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                Hash actual: {selectedMod.sourceHash} · Estado: {selectedMod.compatibilityState}
              </div>
              <button
                onClick={async () => {
                  const res = await onUpdateSourceAndWatch(selectedMod.id, sourceDraft);
                  if (res) setWatchMessage(res.message);
                }}
                disabled={busyAction !== null}
                className="px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 rounded-lg flex items-center gap-2 cursor-pointer"
              >
                <Save className="w-4 h-4" />
                Guardar Cambio y Revalidar Compatibilidad
              </button>
            </div>

            {watchMessage && (
              <div className="p-3 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-800 dark:text-slate-200">
                {watchMessage}
              </div>
            )}
          </section>
        )}

        {/* Workspace File Explorer */}
        <section className="bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <FolderOpen className="w-4 h-4 text-blue-500" /> Explorador Real de Archivos del Workspace ({wsFiles.length})
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                {activeProject.workspacePath}
              </p>
            </div>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
            <div className="max-h-72 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800">
              {wsFiles.map((f) => (
                <button
                  key={f.relativePath}
                  onClick={() => void handleOpenWorkspaceFile(f.relativePath)}
                  className={`w-full px-4 py-2.5 text-left text-xs flex items-center justify-between gap-2 hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer ${
                    openedFile?.relativePath === f.relativePath ? 'bg-blue-50/70 dark:bg-blue-950/30 font-medium' : ''
                  }`}
                >
                  <span className="font-mono truncate flex items-center gap-1.5 text-slate-800 dark:text-slate-200">
                    <FileText className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                    {f.relativePath}
                  </span>
                  <span className="font-mono text-[11px] text-slate-500 tabular-nums shrink-0">
                    {f.sizeBytes} B
                  </span>
                </button>
              ))}
            </div>
            <div className="lg:col-span-2 p-4 bg-slate-50 dark:bg-slate-950/70">
              {filesLocked ? (
                <div className="h-full flex flex-col items-center justify-center gap-3 text-xs text-slate-500 py-10">
                  <span>Desbloquea la sesión Admin para inspeccionar archivos locales del workspace.</span>
                  <button
                    type="button"
                    onClick={onRequireAuth}
                    className="px-3 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md cursor-pointer"
                  >
                    Desbloquear Sesión Admin
                  </button>
                </div>
              ) : openedFile ? (
                <div className="space-y-2">
                  <div className="text-xs font-mono text-slate-500 flex items-center justify-between">
                    <span>{openedFile.relativePath}</span>
                    <span>{openedFile.language}</span>
                  </div>
                  <pre className="text-xs font-mono overflow-x-auto max-h-60 text-slate-800 dark:text-slate-200">
                    {openedFile.content}
                  </pre>
                </div>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-500 py-10">
                  Selecciona un archivo de la lista para inspeccionar su contenido real en disco.
                </div>
              )}
            </div>
          </div>
        </section>
      </div>
    );
  }

  // ---------------------------------------------------------------------------
  // MODE: 'arquitectura'
  // ---------------------------------------------------------------------------
  return (
    <div className="space-y-8">
      <header className="pb-6 border-b border-slate-200 dark:border-slate-800">
        <h1 className="text-2xl font-semibold text-slate-900 dark:text-white">
          Arquitectura Multilenguaje y Grafo de Contratos
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
          Visualización de módulos, lenguajes activos, contratos de comunicación NOVA Bridge, grupos de conflicto y pruebas de ejecución en vivo.
        </p>
      </header>

      {/* Topology Grid */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {activeProject.modules.map((mod) => {
          const activeVer = mod.versions.find((v) => v.id === mod.activeVersionId) ?? mod.versions[0];
          const canaryVer = mod.canaryVersionId
            ? mod.versions.find((v) => v.id === mod.canaryVersionId)
            : null;
          return (
            <div
              key={mod.id}
              className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg flex flex-col justify-between gap-4"
            >
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                    {mod.filePath}
                  </span>
                  <span className="text-xs font-mono font-medium text-blue-600 dark:text-blue-400">
                    {activeVer?.language.toUpperCase()}
                  </span>
                </div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                  <GitBranch className="w-4 h-4 text-slate-400" /> {mod.name}
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {mod.description}
                </p>

                <div className="pt-2 border-t border-slate-200 dark:border-slate-800 text-xs space-y-1 font-mono text-slate-600 dark:text-slate-300">
                  <div>
                    Contrato Entrada: {mod.contract.inputs.map((i) => `${i.name}:${i.type}`).join(', ')}
                  </div>
                  <div>
                    Contrato Salida: {mod.contract.outputs.map((o) => `${o.name}:${o.type}`).join(', ')}
                  </div>
                  <div>
                    Grupo conflicto: {mod.sharedStateKey}
                    {mod.dependsOn.length > 0 ? ` · Depende de ${mod.dependsOn.join(', ')}` : ' · Independiente'}
                  </div>
                  {canaryVer && (
                    <div className="text-amber-600 dark:text-amber-400">
                      Canary {mod.canaryPercent}% → {canaryVer.label}
                    </div>
                  )}
                  <div className="text-emerald-600 dark:text-emerald-400">
                    Circuit Breaker: Activo · Bridge Guard: Habilitado
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                <button
                  onClick={async () => {
                    const res = await onInvokeLiveModule(mod.id, false);
                    if (res) setLiveOutput({ module: mod.name, ...res });
                  }}
                  disabled={busyAction !== null}
                  className="w-full px-3 py-2 text-xs font-medium text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md flex items-center justify-center gap-2 cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5 text-blue-500" /> Invocar vía NOVA Bridge
                </button>
                <button
                  onClick={async () => {
                    const res = await onInvokeLiveModule(mod.id, true);
                    if (res) setLiveOutput({ module: mod.name, pruebaSchemaInvalido: true, ...res });
                  }}
                  disabled={busyAction !== null}
                  className="w-full px-3 py-1.5 text-[11px] font-medium text-amber-700 dark:text-amber-400 border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md flex items-center justify-center gap-1.5 cursor-pointer"
                >
                  <ShieldAlert className="w-3.5 h-3.5" /> Probar Validación Estricta (Payload Inválido)
                </button>
              </div>
            </div>
          );
        })}
      </section>

      {liveOutput && (
        <section className="p-5 bg-white dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg space-y-2">
          <div className="text-sm font-semibold text-slate-900 dark:text-white">
            Respuesta en Vivo a través de NOVA Bridge + NOVA HTTP
          </div>
          <pre className="p-3 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto text-slate-800 dark:text-slate-200">
            {JSON.stringify(liveOutput, null, 2)}
          </pre>
        </section>
      )}
    </div>
  );
};
