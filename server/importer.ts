import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  DependencyFinding,
  ModuleContract,
  ProjectRecord,
  SupportedLanguage,
} from '../src/types.ts';
import {
  addAuditLog,
  DEFAULT_OWNER_ID,
  db,
  defaultTurboState,
  getProjectById,
  sha256,
  WORKSPACES_DIR,
} from './db.ts';
import { resolveSafePath, validateLocalImportDirectory } from './security.ts';

const MAX_IMPORT_FILES = 500;
const MAX_IMPORT_TOTAL_BYTES = 25 * 1024 * 1024;
const MAX_SINGLE_FILE_BYTES = 2 * 1024 * 1024;

interface ImportedFileEntry {
  relativePath: string;
  content: string;
}

function scanDependenciesFromManifests(
  projectId: string,
  wsPath: string,
  manifests: string[],
): Array<Omit<DependencyFinding, 'id' | 'projectId'>> {
  const findings: Array<Omit<DependencyFinding, 'id' | 'projectId'>> = [];

  for (const mf of manifests) {
    const full = path.join(wsPath, mf);
    if (!fs.existsSync(full)) continue;
    const raw = fs.readFileSync(full, 'utf8');

    if (mf.endsWith('requirements.txt') || mf.endsWith('pyproject.toml')) {
      if (/requests\s*[=<>~!]+\s*2\.(2[0-9]|1\d)/i.test(raw) || /\brequests\b/i.test(raw)) {
        findings.push({
          manifestFile: mf,
          packageName: 'requests',
          currentVersion: 'detectado en manifiesto',
          ecosystem: 'python',
          severity: 'both',
          issue: 'Cliente HTTP síncrono sin multiplexación ni pooling avanzado por defecto.',
          recommendedAlternative: 'httpx (con HTTP/2 y pool asíncrono) o requests >= 2.32.3',
          estimatedGain: 'Hasta 3× más throughput en llamadas externas',
          applied: false,
        });
      }
      if (/\bjsonschema\b/i.test(raw)) {
        findings.push({
          manifestFile: mf,
          packageName: 'jsonschema',
          currentVersion: 'detectado en manifiesto',
          ecosystem: 'python',
          severity: 'performance',
          issue: 'Validación pura en Python lenta para cargas JSON repetitivas.',
          recommendedAlternative: 'fastjsonschema o pydantic-core (C/Rust)',
          estimatedGain: '5× a 12× menor latencia de validación',
          applied: false,
        });
      }
      if (!/orjson|ujson/i.test(raw)) {
        findings.push({
          manifestFile: mf,
          packageName: 'json (stdlib Python)',
          currentVersion: 'stdlib',
          ecosystem: 'python',
          severity: 'performance',
          issue: 'Serialización estándar Python es más lenta que alternativas compiladas en C/Rust.',
          recommendedAlternative: 'orjson',
          estimatedGain: '3× a 6× más rápido en payloads grandes',
          applied: false,
        });
      }
    }

    if (mf.endsWith('package.json')) {
      if (/"moment"\s*:/i.test(raw)) {
        findings.push({
          manifestFile: mf,
          packageName: 'moment',
          currentVersion: 'detectado en package.json',
          ecosystem: 'nodejs',
          severity: 'performance',
          issue: 'Librería pesada no compatible con tree-shaking (~70 KB minificada).',
          recommendedAlternative: 'dayjs o date-fns',
          estimatedGain: '-85% tamaño de bundle en fechas',
          applied: false,
        });
      }
      if (/"lodash"\s*:/i.test(raw)) {
        findings.push({
          manifestFile: mf,
          packageName: 'lodash',
          currentVersion: 'detectado en package.json',
          ecosystem: 'nodejs',
          severity: 'performance',
          issue: 'Importación monolítica aumenta peso JS inicial.',
          recommendedAlternative: 'Métodos nativos ES2023 o lodash-es por submódulo',
          estimatedGain: '-40 KB a -65 KB en frontend',
          applied: false,
        });
      }
    }
  }

  return findings;
}

function detectWorkloadKind(source: string): 'cpu_bound' | 'search_lookup' | 'serialization' | 'io_bound' {
  if (/for\s+.*\s+in\s+.*:\s*[\r\n]+\s+.*for\s+.*\s+in\s+/.test(source) && /==/.test(source)) {
    return 'search_lookup';
  }
  if (/json\.dumps|json\.loads|JSON\.stringify/.test(source)) {
    return 'serialization';
  }
  if (/for\s+.*range\(|while\s+|\*\*|\*\s+/.test(source)) {
    return 'cpu_bound';
  }
  return 'io_bound';
}

function defaultContractForSource(source: string): ModuleContract {
  const workload = detectWorkloadKind(source);
  if (workload === 'search_lookup') {
    return {
      inputs: [
        { name: 'catalog', type: 'string[]', description: 'Lista de elementos de catálogo' },
        { name: 'queries', type: 'string[]', description: 'Consultas a validar' },
      ],
      outputs: [{ name: 'matched', type: 'string[]', description: 'Coincidencias detectadas' }],
      sampleInput: {
        catalog: Array.from({ length: 1200 }, (_, i) => `ITEM-${i}`),
        queries: Array.from({ length: 180 }, (_, i) => `ITEM-${(i * 11) % 1400}`),
      },
      testCases: [
        { name: 'Estándar', kind: 'standard', input: { catalog: ['A', 'B', 'C'], queries: ['C', 'X', 'A'] } },
        { name: 'Vacío', kind: 'edge', input: { catalog: ['A'], queries: [] } },
      ],
    };
  }
  return {
    inputs: [
      { name: 'values', type: 'number[]', description: 'Entrada numérica del módulo' },
      { name: 'rounds', type: 'number', description: 'Iteraciones' },
    ],
    outputs: [{ name: 'result', type: 'object', description: 'Salida JSON del módulo' }],
    sampleInput: {
      values: Array.from({ length: 240 }, (_, i) => i + 1.5),
      weights: [1.1, 0.9, 1.3],
      rounds: 80,
    },
    testCases: [
      { name: 'Estándar', kind: 'standard', input: { values: [1, 2, 3, 4], weights: [1.0], rounds: 5 } },
      { name: 'Lista vacía', kind: 'edge', input: { values: [], weights: [1.0], rounds: 3 } },
    ],
  };
}

export function importProjectWorkspace(params: {
  name: string;
  description?: string;
  origin: 'imported_zip' | 'imported_local' | 'imported_files';
  zipBase64?: string;
  localPath?: string;
  files?: ImportedFileEntry[];
  ownerId?: string;
}): ProjectRecord {
  const ownerId = params.ownerId || DEFAULT_OWNER_ID;
  const projectId = `proj_${crypto.randomUUID().slice(0, 8)}`;
  const wsPath = path.join(WORKSPACES_DIR, projectId);
  fs.mkdirSync(wsPath, { recursive: true });

  if (params.origin === 'imported_zip' && params.zipBase64) {
    const zipFile = path.join(wsPath, '__upload.zip');
    const cleanB64 = params.zipBase64.replace(/^data:[^;]+;base64,/, '');
    const zipBuf = Buffer.from(cleanB64, 'base64');
    if (zipBuf.length > 12 * 1024 * 1024) {
      throw new Error('El archivo ZIP excede el límite máximo permitido (12 MB).');
    }
    fs.writeFileSync(zipFile, zipBuf);
    // Extract safely via Python zipfile with path-traversal, symlink, and ZIP-bomb protection
    const extractor = `
import os, stat, sys, zipfile
zf_path, dest = sys.argv[1], os.path.realpath(sys.argv[2])
max_files, max_total = int(sys.argv[3]), int(sys.argv[4])
count, total = 0, 0
with zipfile.ZipFile(zf_path, 'r') as zf:
    for member in zf.infolist():
        if member.is_dir(): continue
        mode = (member.external_attr >> 16) & 0o170000
        if mode == stat.S_IFLNK:
            raise RuntimeError("Enlace simbólico bloqueado en ZIP: " + member.filename)
        count += 1
        if count > max_files:
            raise RuntimeError("Límite de archivos excedido en ZIP")
        target = os.path.abspath(os.path.join(dest, member.filename))
        if not target.startswith(dest + os.sep):
            raise RuntimeError("Path traversal bloqueado en ZIP: " + member.filename)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with zf.open(member) as src, open(target, 'wb') as out:
            while True:
                chunk = src.read(65536)
                if not chunk: break
                total += len(chunk)
                if total > max_total:
                    raise RuntimeError("Límite de tamaño descomprimido excedido (ZIP bomb guard)")
                out.write(chunk)
`;
    execFileSync(
      'python3',
      ['-c', extractor, zipFile, wsPath, String(MAX_IMPORT_FILES), String(MAX_IMPORT_TOTAL_BYTES)],
      { timeout: 10000 },
    );
    fs.unlinkSync(zipFile);
  } else if (params.origin === 'imported_local' && params.localPath) {
    const safeRoot = validateLocalImportDirectory(params.localPath);
    let copiedCount = 0;
    let copiedBytes = 0;
    const copyFiltered = (src: string, dst: string) => {
      fs.mkdirSync(dst, { recursive: true });
      for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
        if (entry.isSymbolicLink()) continue;
        if (['node_modules', '.git', '.nova-data', '__pycache__', 'dist', 'target'].includes(entry.name)) {
          continue;
        }
        const s = path.join(src, entry.name);
        const d = resolveSafePath(wsPath, path.relative(safeRoot, s));
        if (entry.isDirectory()) {
          copyFiltered(s, d);
        } else if (entry.isFile()) {
          const st = fs.statSync(s);
          if (st.size > MAX_SINGLE_FILE_BYTES) continue;
          copiedCount += 1;
          copiedBytes += st.size;
          if (copiedCount > MAX_IMPORT_FILES || copiedBytes > MAX_IMPORT_TOTAL_BYTES) {
            throw new Error('El directorio local excede los límites de archivos o tamaño de NOVA.');
          }
          fs.copyFileSync(s, d);
        }
      }
    };
    copyFiltered(safeRoot, wsPath);
  } else if (Array.isArray(params.files) && params.files.length > 0) {
    if (params.files.length > MAX_IMPORT_FILES) {
      throw new Error(`Demasiados archivos enviados (máximo ${MAX_IMPORT_FILES}).`);
    }
    let totalBytes = 0;
    for (const f of params.files) {
      const byteLen = Buffer.byteLength(f.content || '', 'utf8');
      if (byteLen > MAX_SINGLE_FILE_BYTES) {
        throw new Error(`Archivo ${f.relativePath} excede el límite de 2 MB.`);
      }
      totalBytes += byteLen;
      if (totalBytes > MAX_IMPORT_TOTAL_BYTES) {
        throw new Error('El tamaño total de los archivos excede el límite de 25 MB.');
      }
      const safeRel = f.relativePath.replace(/^\/+/, '');
      const target = resolveSafePath(wsPath, safeRel);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, f.content, 'utf8');
    }
  } else {
    throw new Error('Debes proporcionar un ZIP, una ruta local válida o archivos del proyecto.');
  }

  // Scan workspace recursively to detect languages, manifests & runnable modules
  const foundFiles: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      if (['node_modules', '.git', '__pycache__', 'dist'].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else foundFiles.push(path.relative(wsPath, full));
    }
  };
  walk(wsPath);

  const langCounts = new Map<SupportedLanguage, number>();
  const manifests: string[] = [];
  const candidateModuleFiles: Array<{ rel: string; lang: SupportedLanguage; content: string }> = [];

  for (const rel of foundFiles) {
    const base = path.basename(rel);
    if (['requirements.txt', 'pyproject.toml', 'package.json', 'Cargo.toml', 'go.mod'].includes(base)) {
      manifests.push(rel);
    }
    if (/\.py$/i.test(rel)) {
      langCounts.set('python', (langCounts.get('python') ?? 0) + 1);
      candidateModuleFiles.push({ rel, lang: 'python', content: fs.readFileSync(path.join(wsPath, rel), 'utf8') });
    } else if (/\.cpp$|\.cc$|\.c$/i.test(rel)) {
      langCounts.set('cpp', (langCounts.get('cpp') ?? 0) + 1);
    } else if (/\.m?js$/i.test(rel)) {
      langCounts.set('javascript', (langCounts.get('javascript') ?? 0) + 1);
      if (!rel.includes('public/')) {
        candidateModuleFiles.push({ rel, lang: 'nodejs', content: fs.readFileSync(path.join(wsPath, rel), 'utf8') });
      }
    } else if (/\.ts$/i.test(rel)) {
      langCounts.set('typescript', (langCounts.get('typescript') ?? 0) + 1);
    } else if (/\.rs$/i.test(rel)) {
      langCounts.set('rust', (langCounts.get('rust') ?? 0) + 1);
    } else if (/\.go$/i.test(rel)) {
      langCounts.set('go', (langCounts.get('go') ?? 0) + 1);
    }
  }

  const detectedLanguages = Array.from(langCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .map((e) => e[0]);
  const primaryLanguage: SupportedLanguage = detectedLanguages[0] ?? 'python';
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO projects (
      id, owner_id, name, description, origin, workspace_path, primary_language, detected_languages,
      manifests, governance_mode, latency_threshold_ms, min_improvement_percent, turbo_state,
      web_report, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    projectId,
    ownerId,
    params.name.trim(),
    params.description?.trim() || `Proyecto importado (${foundFiles.length} archivos escaneados)`,
    params.origin,
    wsPath,
    primaryLanguage,
    JSON.stringify(detectedLanguages.length > 0 ? detectedLanguages : ['python']),
    JSON.stringify(manifests),
    'supervised',
    25,
    25,
    JSON.stringify(defaultTurboState()),
    null,
    now,
    now,
  );

  // Register up to 6 discovered Python/Node runnable modules
  const runnableModules = candidateModuleFiles
    .filter((f) => /def\s+compute|function\s+compute|export\s+(async\s+)?function|def\s+\w+/.test(f.content))
    .slice(0, 6);

  for (const modFile of runnableModules) {
    const modId = `mod_${crypto.randomUUID().slice(0, 8)}`;
    const verId = `ver_${modId}_v1`;
    const baseName = path.basename(modFile.rel, path.extname(modFile.rel));
    const workload = detectWorkloadKind(modFile.content);
    const contract = defaultContractForSource(modFile.content);

    // Ensure imported Python file exposes compute(payload) wrapper if needed or run as-is if it has compute
    let runnableSource = modFile.content;
    if (modFile.lang === 'python' && !/def\s+compute\s*\(/.test(runnableSource)) {
      const fnMatch = runnableSource.match(/def\s+([a-zA-Z_]\w*)\s*\(/);
      const targetFn = fnMatch ? fnMatch[1] : null;
      if (targetFn) {
        runnableSource += `\n\ndef compute(payload):\n    return ${targetFn}(payload)\n`;
      } else {
        runnableSource += `\n\ndef compute(payload):\n    return {"status": "ok", "inputKeys": list(payload.keys())}\n`;
      }
      fs.writeFileSync(path.join(wsPath, modFile.rel), runnableSource, 'utf8');
    }

    db.prepare(`
      INSERT INTO modules (
        id, project_id, name, file_path, entry_function, description, workload_kind,
        primary_language, active_version_id, canary_version_id, canary_percent, source_hash,
        compatibility_state, shared_state_key, depends_on, contract_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      modId,
      projectId,
      baseName,
      modFile.rel,
      'compute',
      `Módulo importado desde ${modFile.rel}`,
      workload,
      modFile.lang,
      verId,
      null,
      0,
      sha256(runnableSource),
      'synced',
      baseName,
      JSON.stringify([]),
      JSON.stringify(contract),
    );

    db.prepare(`
      INSERT INTO module_versions (
        id, module_id, label, language, strategy, source_code, artifact_path,
        status, traffic_percent, created_at, notes, ai_assisted
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      verId,
      modId,
      `v1-${modFile.lang} (Importado)`,
      modFile.lang,
      'original',
      runnableSource,
      path.join(wsPath, modFile.rel),
      'active',
      100,
      now,
      'Código original del proyecto importado.',
      0,
    );
  }

  const depFindings = scanDependenciesFromManifests(projectId, wsPath, manifests);
  for (const dep of depFindings) {
    db.prepare(`
      INSERT INTO dependency_findings (
        id, project_id, manifest_file, package_name, current_version, ecosystem,
        severity, issue, recommended_alternative, estimated_gain, applied
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      `dep_${crypto.randomUUID().slice(0, 8)}`,
      projectId,
      dep.manifestFile,
      dep.packageName,
      dep.currentVersion,
      dep.ecosystem,
      dep.severity,
      dep.issue,
      dep.recommendedAlternative,
      dep.estimatedGain,
      0,
    );
  }

  addAuditLog(
    {
      projectId,
      moduleId: null,
      actor: 'Importador Universal',
      action: 'project_imported',
      summary: `Proyecto "${params.name}" importado (${foundFiles.length} archivos, ${runnableModules.length} módulos)`,
      details: `Lenguajes detectados: ${detectedLanguages.join(', ') || 'ninguno'}. Manifiestos: ${manifests.join(', ') || 'ninguno'}.`,
      canRollback: false,
    },
    ownerId,
  );

  const hydrated = getProjectById(projectId);
  if (!hydrated) throw new Error('Error recuperando proyecto importado');
  return hydrated;
}
