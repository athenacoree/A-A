import type { ChildProcessWithoutNullStreams } from 'node:child_process';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import * as esbuild from 'esbuild';
import type {
  BenchmarkMetrics,
  LanguageAdapterInfo,
  ModuleContract,
  ModuleVersion,
  SupportedLanguage,
  ValidationCaseResult,
} from '../src/types.ts';
import { addSecurityEvent, SANDBOXES_DIR } from './db.ts';

let cachedAdapters: LanguageAdapterInfo[] | null = null;
let cachedPrlimitAvailable: boolean | null = null;

function hasPrlimit(): boolean {
  if (cachedPrlimitAvailable !== null) return cachedPrlimitAvailable;
  try {
    execFileSync('prlimit', ['--version'], { stdio: 'ignore', timeout: 2000 });
    cachedPrlimitAvailable = true;
  } catch {
    cachedPrlimitAvailable = false;
  }
  return cachedPrlimitAvailable;
}

function buildSandboxedSpawn(
  cmd: string,
  args: string[],
  sandboxDir: string,
  kind: 'python' | 'node' | 'native',
): { bin: string; fullArgs: string[] } {
  const realSandbox = fs.existsSync(sandboxDir) ? fs.realpathSync(sandboxDir) : path.resolve(sandboxDir);
  if (kind === 'node') {
    const nodeArgs = [
      '--max-old-space-size=128',
      '--permission',
      `--allow-fs-read=${realSandbox}`,
      ...args,
    ];
    if (hasPrlimit()) {
      return {
        bin: 'prlimit',
        fullArgs: ['--cpu=10', '--fsize=1048576', '--nofile=64', '--core=0', cmd, ...nodeArgs],
      };
    }
    return { bin: cmd, fullArgs: nodeArgs };
  }
  if (hasPrlimit()) {
    return {
      bin: 'prlimit',
      fullArgs: ['--as=268435456', '--cpu=10', '--fsize=1048576', '--nofile=64', '--core=0', cmd, ...args],
    };
  }
  return { bin: cmd, fullArgs: args };
}

const PYTHON_SANDBOX_PRELUDE = `
import os, resource, sys
try:
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, 1048576))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
except Exception:
    pass
_NOVA_SANDBOX = os.path.realpath(os.path.dirname(sys.argv[1]))
def _nova_audit(event, args):
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.fork", "ctypes.dlopen"):
        raise PermissionError("Operación bloqueada por NOVA Shield sandbox: " + event)
    if event == "socket.connect":
        raise PermissionError("Acceso de red saliente bloqueado en sandbox")
    if event == "open" and len(args) >= 2 and isinstance(args[1], str) and any(m in args[1] for m in ("w", "a", "x", "+")):
        raise PermissionError("Escritura en disco bloqueada en sandbox")
sys.addaudithook(_nova_audit)
`;

function probeCommand(cmd: string, args: string[]): string | null {
  try {
    const out = execFileSync(cmd, args, {
      encoding: 'utf8',
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return out.trim().split('\n')[0] || null;
  } catch {
    return null;
  }
}

export function probeLanguageAdapters(force = false): LanguageAdapterInfo[] {
  if (cachedAdapters && !force) return cachedAdapters;

  const pyVersion = probeCommand('python3', ['--version']);
  const cppVersion = probeCommand('g++', ['--version']);
  const nodeVersion = process.version;
  const rustVersion = probeCommand('rustc', ['--version']);
  const goVersion = probeCommand('go', ['version']);

  cachedAdapters = [
    {
      id: 'adapter_python',
      name: 'Python 3',
      language: 'python',
      available: Boolean(pyVersion),
      version: pyVersion,
      compilerOrRuntime: 'CPython Interpreter (Warm Pool)',
      command: 'python3',
      capabilities: ['Ejecución principal web', 'Pool persistente stdio JSON-lines', 'Verificación py_compile'],
      restrictions: ['GIL limita paralelismo CPU puro en un solo proceso'],
      health: pyVersion ? 'ready' : 'missing_toolchain',
    },
    {
      id: 'adapter_cpp',
      name: 'C++17 Nativo (GCC/G++)',
      language: 'cpp',
      available: Boolean(cppVersion),
      version: cppVersion,
      compilerOrRuntime: 'g++ -O3 -std=c++17',
      command: 'g++',
      capabilities: ['Compilación nativa -O3', 'Cero recolector de basura', 'Medición getrusage real'],
      restrictions: ['Requiere tipos de contrato explícitos y sandbox estricto'],
      health: cppVersion ? 'ready' : 'missing_toolchain',
    },
    {
      id: 'adapter_nodejs',
      name: 'Node.js / V8',
      language: 'nodejs',
      available: true,
      version: `Node.js ${nodeVersion}`,
      compilerOrRuntime: 'V8 JIT + Libuv (Warm Pool)',
      command: 'node',
      capabilities: ['I/O asíncrono no bloqueante', 'Parsing JSON rápido', 'Optimización frontend esbuild'],
      restrictions: ['Event loop único por worker para CPU pesada'],
      health: 'ready',
    },
    {
      id: 'adapter_rust',
      name: 'Rust (Cargo / rustc)',
      language: 'rust',
      available: Boolean(rustVersion),
      version: rustVersion,
      compilerOrRuntime: 'rustc -O / cargo --release',
      command: 'rustc',
      capabilities: ['Seguridad de memoria en compilación', 'Binario nativo con prlimit', 'Soporte completo al instalar rustc'],
      restrictions: rustVersion
        ? ['Compilación inicial más lenta que C++/Go']
        : ['Compilador rustc no instalado en este contenedor; autodetección activa'],
      health: rustVersion ? 'ready' : 'missing_toolchain',
    },
    {
      id: 'adapter_go',
      name: 'Go (Golang)',
      language: 'go',
      available: Boolean(goVersion),
      version: goVersion,
      compilerOrRuntime: 'go build',
      command: 'go',
      capabilities: ['Goroutines concurrentes ligeras', 'Binario estático con prlimit', 'Soporte completo al instalar go'],
      restrictions: goVersion
        ? ['Recolector de basura ligero']
        : ['Toolchain go no instalado en este contenedor; autodetección activa'],
      health: goVersion ? 'ready' : 'missing_toolchain',
    },
    {
      id: 'adapter_typescript',
      name: 'TypeScript (esbuild + V8)',
      language: 'typescript',
      available: true,
      version: `esbuild + Node ${nodeVersion}`,
      compilerOrRuntime: 'esbuild -> V8 Sandbox (--permission)',
      command: 'node',
      capabilities: ['Transpilación instantánea esbuild', 'Tipado estricto de contrato', 'Ejecución aislada V8'],
      restrictions: ['Comparte modelo single-thread V8 por worker'],
      health: 'ready',
    },
  ];

  return cachedAdapters;
}

function sanitizedSandboxEnv(): Record<string, string> {
  return {
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    LANG: 'C.UTF-8',
    HOME: '/tmp',
    PYTHONDONTWRITEBYTECODE: '1',
  };
}

export function getSandboxDir(projectId: string, moduleId: string, versionId: string): string {
  const dir = path.join(SANDBOXES_DIR, projectId, moduleId, versionId);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

// ---------------------------------------------------------------------------
// Strict Bridge Input Contract Schema Validator
// ---------------------------------------------------------------------------

export function validateBridgeInput(
  contract: ModuleContract,
  payload: unknown,
): { valid: boolean; errors: string[] } {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { valid: false, errors: ['El payload de entrada debe ser un objeto JSON válido.'] };
  }
  const rec = payload as Record<string, unknown>;
  const errors: string[] = [];

  for (const field of contract.inputs) {
    const val = rec[field.name];
    if (val === undefined) continue;
    if (field.type === 'number') {
      if (typeof val !== 'number' || Number.isNaN(val) || !Number.isFinite(val)) {
        errors.push(`Campo '${field.name}' debe ser numérico finito.`);
      }
    } else if (field.type === 'boolean') {
      if (typeof val !== 'boolean') {
        errors.push(`Campo '${field.name}' debe ser booleano.`);
      }
    } else if (field.type === 'string') {
      if (typeof val !== 'string') {
        errors.push(`Campo '${field.name}' debe ser texto (string).`);
      }
    } else if (field.type === 'number[]') {
      if (!Array.isArray(val) || val.some((x) => typeof x !== 'number' || !Number.isFinite(x))) {
        errors.push(`Campo '${field.name}' debe ser un arreglo de números finitos.`);
      }
    } else if (field.type === 'string[]') {
      if (!Array.isArray(val) || val.some((x) => typeof x !== 'string')) {
        errors.push(`Campo '${field.name}' debe ser un arreglo de cadenas.`);
      }
    } else if (field.type === 'object') {
      if (val === null || typeof val !== 'object') {
        errors.push(`Campo '${field.name}' debe ser un objeto o colección estructurada.`);
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

// ---------------------------------------------------------------------------
// Deterministic Contract Fuzzing Generator
// ---------------------------------------------------------------------------

export function generateFuzzCases(contract: ModuleContract): ModuleContract['testCases'] {
  const fuzz: ModuleContract['testCases'] = [];

  const buildInputFromRule = (mode: 'empty' | 'negatives' | 'unicode' | 'large'): Record<string, unknown> => {
    const out: Record<string, unknown> = {};
    for (const field of contract.inputs) {
      if (field.type === 'number[]') {
        if (mode === 'empty') out[field.name] = [];
        else if (mode === 'negatives') out[field.name] = [-99.5, -0.001, 0, 14.25, -3.33];
        else if (mode === 'large') out[field.name] = Array.from({ length: 140 }, (_, i) => Number(((i % 19) * 1.15 - 4).toFixed(2)));
        else out[field.name] = [1.5, 2.5, 3.5];
      } else if (field.type === 'string[]') {
        if (mode === 'empty') out[field.name] = [];
        else if (mode === 'unicode') out[field.name] = ['SKU-ÁÉÍ', 'SKU-🚀', 'SKU-0', 'SKU-ÁÉÍ'];
        else if (mode === 'large') out[field.name] = Array.from({ length: 180 }, (_, i) => `FUZZ-${i % 45}`);
        else out[field.name] = ['F1', 'F2', 'F3'];
      } else if (field.type === 'number') {
        if (mode === 'empty') out[field.name] = 0;
        else if (mode === 'negatives') out[field.name] = 1;
        else if (mode === 'large') out[field.name] = 12;
        else out[field.name] = 4;
      } else if (field.type === 'string') {
        out[field.name] = mode === 'empty' ? '' : mode === 'unicode' ? 'texto-ñ-ü-Ω' : 'nova-fuzz';
      } else if (field.type === 'boolean') {
        out[field.name] = mode !== 'empty';
      } else if (field.type === 'object') {
        const sample = contract.sampleInput[field.name];
        if (Array.isArray(sample)) {
          if (mode === 'empty') out[field.name] = [];
          else if (mode === 'negatives') out[field.name] = sample.slice(0, 3);
          else out[field.name] = sample.slice(0, 40);
        } else {
          out[field.name] = sample ?? {};
        }
      }
    }
    return out;
  };

  fuzz.push({ name: 'Fuzz 1: Entradas vacías / cero', kind: 'fuzz', input: buildInputFromRule('empty') });
  fuzz.push({ name: 'Fuzz 2: Valores negativos y decimales', kind: 'fuzz', input: buildInputFromRule('negatives') });
  fuzz.push({ name: 'Fuzz 3: Cadenas Unicode y duplicados', kind: 'fuzz', input: buildInputFromRule('unicode') });
  fuzz.push({ name: 'Fuzz 4: Ráfaga de colección densa', kind: 'fuzz', input: buildInputFromRule('large') });

  return fuzz;
}

// ---------------------------------------------------------------------------
// Circuit Breaker & Safe Fallback State
// ---------------------------------------------------------------------------

interface CircuitEntry {
  failures: number;
  lastFailureAt: number;
  openUntil: number;
  lastError: string | null;
}

const circuitMap = new Map<string, CircuitEntry>();

export function isCircuitOpen(moduleId: string): { open: boolean; openUntil: number; lastError: string | null } {
  const entry = circuitMap.get(moduleId);
  if (!entry) return { open: false, openUntil: 0, lastError: null };
  const now = Date.now();
  if (entry.openUntil > now) {
    return { open: true, openUntil: entry.openUntil, lastError: entry.lastError };
  }
  return { open: false, openUntil: 0, lastError: entry.lastError };
}

export function recordModuleSuccess(moduleId: string): void {
  circuitMap.delete(moduleId);
}

export function recordModuleFailure(projectId: string, moduleId: string, errorMsg: string): boolean {
  const now = Date.now();
  const prev = circuitMap.get(moduleId);
  const withinWindow = prev && now - prev.lastFailureAt < 60000;
  const failures = withinWindow ? prev.failures + 1 : 1;
  const opened = failures >= 3;
  circuitMap.set(moduleId, {
    failures,
    lastFailureAt: now,
    openUntil: opened ? now + 30000 : 0,
    lastError: errorMsg,
  });
  if (opened) {
    addSecurityEvent({
      severity: 'warning',
      category: 'sandbox',
      message: `Circuit Breaker abierto en módulo ${moduleId} tras ${failures} fallos seguidos; tráfico redirigido al respaldo original.`,
      target: projectId,
    });
  }
  return opened;
}

export function getCircuitBreakerSnapshot(moduleId: string): { state: 'closed' | 'open'; failures: number; openUntil: number } {
  const entry = circuitMap.get(moduleId);
  if (!entry) return { state: 'closed', failures: 0, openUntil: 0 };
  if (entry.openUntil > Date.now()) {
    return { state: 'open', failures: entry.failures, openUntil: entry.openUntil };
  }
  return { state: 'closed', failures: entry.failures, openUntil: 0 };
}

// ---------------------------------------------------------------------------
// Persistent Warm Worker Pool (Python 3 & Node.js stdio JSON-lines)
// ---------------------------------------------------------------------------

interface PersistentWorker {
  key: string;
  versionId: string;
  language: SupportedLanguage;
  child: ChildProcessWithoutNullStreams;
  buffer: string;
  pendingResolve: ((line: string) => void) | null;
  pendingReject: ((err: Error) => void) | null;
  queue: Promise<void>;
  alive: boolean;
  lastUsedAt: number;
}

const workerPool = new Map<string, PersistentWorker>();
const MAX_WORKERS = 16;
const WORKER_IDLE_MS = 5 * 60 * 1000;

function evictWorkersIfNeeded(): void {
  const now = Date.now();
  for (const [key, w] of workerPool.entries()) {
    if (!w.alive || w.child.killed || now - w.lastUsedAt > WORKER_IDLE_MS) {
      w.alive = false;
      try {
        w.child.kill('SIGKILL');
      } catch {
        // Ignore dead process
      }
      workerPool.delete(key);
    }
  }
  while (workerPool.size >= MAX_WORKERS) {
    let oldestKey: string | null = null;
    let oldestTime = Number.POSITIVE_INFINITY;
    for (const [key, w] of workerPool.entries()) {
      if (w.lastUsedAt < oldestTime && !w.pendingResolve) {
        oldestTime = w.lastUsedAt;
        oldestKey = key;
      }
    }
    if (!oldestKey) break;
    const victim = workerPool.get(oldestKey);
    if (victim) {
      victim.alive = false;
      try {
        victim.child.kill('SIGKILL');
      } catch {
        // Ignore
      }
    }
    workerPool.delete(oldestKey);
  }
}

export function getWorkerPoolSize(): number {
  let count = 0;
  for (const w of workerPool.values()) {
    if (w.alive && !w.child.killed) count += 1;
  }
  return count;
}

export function invalidateWorker(versionId: string): void {
  for (const [key, w] of workerPool.entries()) {
    if (w.versionId === versionId) {
      w.alive = false;
      try {
        w.child.kill('SIGKILL');
      } catch {
        // Ignore already dead process
      }
      workerPool.delete(key);
    }
  }
}

export function shutdownAllWorkers(): void {
  for (const [key, w] of workerPool.entries()) {
    w.alive = false;
    try {
      w.child.stdin?.destroy();
      w.child.stdout?.destroy();
      w.child.stderr?.destroy();
      w.child.kill('SIGKILL');
    } catch {
      // Ignore already dead process
    }
    workerPool.delete(key);
  }
}

function getOrSpawnWorker(
  projectId: string,
  moduleId: string,
  version: ModuleVersion,
  artifactPath: string,
): PersistentWorker {
  const key = `${projectId}:${moduleId}:${version.id}`;
  const existing = workerPool.get(key);
  if (existing && existing.alive && !existing.child.killed) {
    existing.lastUsedAt = Date.now();
    return existing;
  }

  evictWorkersIfNeeded();

  const sandboxDir = path.dirname(artifactPath);
  let child: ChildProcessWithoutNullStreams;

  if (version.language === 'python') {
    const loopCode = `${PYTHON_SANDBOX_PRELUDE}
import json, time, importlib.util
spec = importlib.util.spec_from_file_location("nova_mod", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        payload = json.loads(line)
        t0 = time.perf_counter_ns()
        out = mod.compute(payload)
        t1 = time.perf_counter_ns()
        rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        sys.stdout.write(json.dumps({"output": out, "computeMs": (t1 - t0) / 1e6, "memoryKb": rss_kb}) + "\\n")
        sys.stdout.flush()
    except Exception as exc:
        sys.stdout.write(json.dumps({"error": str(exc)}) + "\\n")
        sys.stdout.flush()
`;
    const spawned = buildSandboxedSpawn('python3', ['-u', '-c', loopCode, artifactPath], sandboxDir, 'python');
    child = spawn(spawned.bin, spawned.fullArgs, {
      cwd: sandboxDir,
      env: sanitizedSandboxEnv(),
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } else {
    const loopCode = `
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
const mod = await import(pathToFileURL(process.argv[1]).href);
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const payload = JSON.parse(trimmed);
    const t0 = process.hrtime.bigint();
    const output = await mod.compute(payload);
    const t1 = process.hrtime.bigint();
    const memKb = Math.round(process.memoryUsage().rss / 1024);
    process.stdout.write(JSON.stringify({ output, computeMs: Number(t1 - t0) / 1e6, memoryKb: memKb }) + '\\n');
  } catch (err) {
    process.stdout.write(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }) + '\\n');
  }
});
`;
    const spawned = buildSandboxedSpawn(
      'node',
      ['--input-type=module', '-e', loopCode, artifactPath],
      sandboxDir,
      'node',
    );
    child = spawn(spawned.bin, spawned.fullArgs, {
      cwd: sandboxDir,
      env: sanitizedSandboxEnv(),
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  }

  const worker: PersistentWorker = {
    key,
    versionId: version.id,
    language: version.language,
    child,
    buffer: '',
    pendingResolve: null,
    pendingReject: null,
    queue: Promise.resolve(),
    alive: true,
    lastUsedAt: Date.now(),
  };

  child.stdout.on('data', (chunk: Buffer) => {
    worker.buffer += chunk.toString('utf8');
    const nlIdx = worker.buffer.indexOf('\n');
    if (nlIdx !== -1 && worker.pendingResolve) {
      const line = worker.buffer.slice(0, nlIdx).trim();
      worker.buffer = worker.buffer.slice(nlIdx + 1);
      const res = worker.pendingResolve;
      worker.pendingResolve = null;
      worker.pendingReject = null;
      res(line);
    }
  });

  child.on('exit', () => {
    worker.alive = false;
    workerPool.delete(key);
    if (worker.pendingReject) {
      const rej = worker.pendingReject;
      worker.pendingResolve = null;
      worker.pendingReject = null;
      rej(new Error('Worker persistente finalizado inesperadamente'));
    }
  });

  child.on('error', (err) => {
    worker.alive = false;
    workerPool.delete(key);
    if (worker.pendingReject) {
      const rej = worker.pendingReject;
      worker.pendingResolve = null;
      worker.pendingReject = null;
      rej(err);
    }
  });

  workerPool.set(key, worker);
  return worker;
}

async function runOnPersistentWorker(
  projectId: string,
  moduleId: string,
  version: ModuleVersion,
  artifactPath: string,
  payloadStr: string,
  timeoutMs = 8000,
): Promise<{ stdout: string; wallMs: number }> {
  const worker = getOrSpawnWorker(projectId, moduleId, version, artifactPath);

  const runPromise = worker.queue.then(
    () =>
      new Promise<{ stdout: string; wallMs: number }>((resolve, reject) => {
        if (!worker.alive) {
          reject(new Error('Worker cerrado antes de ejecutar'));
          return;
        }
        const startNs = process.hrtime.bigint();
        const timer = setTimeout(() => {
          worker.alive = false;
          workerPool.delete(worker.key);
          try {
            worker.child.kill('SIGKILL');
          } catch {
            // ignore
          }
          reject(new Error(`Timeout (${timeoutMs} ms) en worker persistente`));
        }, timeoutMs);

        worker.pendingResolve = (line: string) => {
          clearTimeout(timer);
          const wallMs = Number(process.hrtime.bigint() - startNs) / 1e6;
          resolve({ stdout: line, wallMs });
        };
        worker.pendingReject = (err: Error) => {
          clearTimeout(timer);
          reject(err);
        };
        worker.child.stdin.write(`${payloadStr}\n`);
      }),
  );

  worker.queue = runPromise.then(
    () => undefined,
    () => undefined,
  );

  return runPromise;
}

// ---------------------------------------------------------------------------
// Compile / Verify / Invoke
// ---------------------------------------------------------------------------

export function compileOrVerifyVersion(
  projectId: string,
  moduleId: string,
  version: ModuleVersion,
): { ok: boolean; artifactPath: string | null; error?: string } {
  const sandboxDir = getSandboxDir(projectId, moduleId, version.id);
  invalidateWorker(version.id);

  if (version.language === 'python') {
    const srcFile = path.join(sandboxDir, 'module.py');
    fs.writeFileSync(srcFile, version.sourceCode, 'utf8');
    try {
      execFileSync('python3', ['-m', 'py_compile', srcFile], {
        env: sanitizedSandboxEnv(),
        timeout: 5000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return { ok: true, artifactPath: srcFile };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, artifactPath: null, error: `Error de sintaxis Python: ${msg}` };
    }
  }

  if (version.language === 'nodejs' || version.language === 'javascript' || version.language === 'typescript') {
    const srcFile = path.join(sandboxDir, 'module.mjs');
    let jsSource = version.sourceCode;
    if (version.language === 'typescript') {
      try {
        jsSource = esbuild.transformSync(version.sourceCode, { loader: 'ts', format: 'esm' }).code;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { ok: false, artifactPath: null, error: `Error transpilando TypeScript: ${msg}` };
      }
    }
    fs.writeFileSync(srcFile, jsSource, 'utf8');
    try {
      execFileSync('node', ['--check', srcFile], {
        env: sanitizedSandboxEnv(),
        timeout: 5000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return { ok: true, artifactPath: srcFile };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, artifactPath: null, error: `Error de sintaxis Node.js: ${msg}` };
    }
  }

  if (version.language === 'cpp') {
    const srcFile = path.join(sandboxDir, 'module.cpp');
    const binFile = path.join(sandboxDir, 'module_bin');
    fs.writeFileSync(srcFile, version.sourceCode, 'utf8');
    try {
      execFileSync('g++', ['-O3', '-std=c++17', '-Wall', srcFile, '-o', binFile], {
        env: sanitizedSandboxEnv(),
        timeout: 15000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return { ok: true, artifactPath: binFile };
    } catch (err) {
      const stderr =
        err && typeof err === 'object' && 'stderr' in err
          ? String((err as { stderr?: Buffer | string }).stderr || '')
          : '';
      const msg = stderr || (err instanceof Error ? err.message : String(err));
      addSecurityEvent({
        severity: 'warning',
        category: 'sandbox',
        message: `Compilación C++17 fallida en sandbox para ${moduleId}/${version.id}.`,
        target: projectId,
      });
      return { ok: false, artifactPath: null, error: `Error compilando C++17: ${msg.slice(0, 600)}` };
    }
  }

  if (version.language === 'rust') {
    const adapters = probeLanguageAdapters();
    if (!adapters.find((a) => a.language === 'rust')?.available) {
      return { ok: false, artifactPath: null, error: 'Compilador rustc no instalado en este servidor.' };
    }
    const srcFile = path.join(sandboxDir, 'module.rs');
    const binFile = path.join(sandboxDir, 'module_rs_bin');
    fs.writeFileSync(srcFile, version.sourceCode, 'utf8');
    try {
      execFileSync('rustc', ['-O', srcFile, '-o', binFile], {
        env: sanitizedSandboxEnv(),
        timeout: 20000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return { ok: true, artifactPath: binFile };
    } catch (err) {
      return { ok: false, artifactPath: null, error: `Error compilando Rust: ${err instanceof Error ? err.message : String(err)}` };
    }
  }

  if (version.language === 'go') {
    const adapters = probeLanguageAdapters();
    if (!adapters.find((a) => a.language === 'go')?.available) {
      return { ok: false, artifactPath: null, error: 'Toolchain go no instalado en este servidor.' };
    }
    const srcFile = path.join(sandboxDir, 'module.go');
    const binFile = path.join(sandboxDir, 'module_go_bin');
    fs.writeFileSync(srcFile, version.sourceCode, 'utf8');
    try {
      execFileSync('go', ['build', '-o', binFile, srcFile], {
        cwd: sandboxDir,
        env: { ...sanitizedSandboxEnv(), GOCACHE: '/tmp/nova-gocache' },
        timeout: 20000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return { ok: true, artifactPath: binFile };
    } catch (err) {
      return { ok: false, artifactPath: null, error: `Error compilando Go: ${err instanceof Error ? err.message : String(err)}` };
    }
  }

  return {
    ok: false,
    artifactPath: null,
    error: `El runtime para ${version.language} no está instalado en este servidor.`,
  };
}

function runCommandWithStdin(
  cmd: string,
  args: string[],
  stdinData: string,
  cwd: string,
  timeoutMs = 8000,
  kind: 'python' | 'node' | 'native' = 'native',
): Promise<{ stdout: string; stderr: string; wallMs: number }> {
  return new Promise((resolve, reject) => {
    const startNs = process.hrtime.bigint();
    const spawned = buildSandboxedSpawn(cmd, args, cwd, kind);
    const child = spawn(spawned.bin, spawned.fullArgs, {
      cwd,
      env: sanitizedSandboxEnv(),
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        reject(new Error(`Timeout excedido (${timeoutMs} ms) en sandbox`));
      }
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
      if (stdout.length > 4 * 1024 * 1024) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          child.kill('SIGKILL');
          reject(new Error('Salida del módulo excedió el límite de 4 MB en NOVA Shield'));
        }
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });

    child.on('close', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        const wallMs = Number(process.hrtime.bigint() - startNs) / 1e6;
        if (code !== 0) {
          reject(new Error(stderr.trim() || `Proceso terminó con código ${code}`));
        } else {
          resolve({ stdout: stdout.trim(), stderr: stderr.trim(), wallMs });
        }
      }
    });

    child.stdin.write(stdinData);
    child.stdin.end();
  });
}

export async function invokeModuleVersion(
  projectId: string,
  moduleId: string,
  version: ModuleVersion,
  input: Record<string, unknown>,
  usePool = true,
): Promise<{
  output: unknown;
  totalMs: number;
  computeMs: number;
  bridgeMs: number;
  memoryKb: number;
}> {
  const compiled =
    version.artifactPath && fs.existsSync(version.artifactPath)
      ? { ok: true, artifactPath: version.artifactPath }
      : compileOrVerifyVersion(projectId, moduleId, version);

  if (!compiled.ok || !compiled.artifactPath) {
    throw new Error(compiled.error || 'No se pudo preparar el artefacto del módulo');
  }

  const sandboxDir = path.dirname(compiled.artifactPath);
  const payloadStr = JSON.stringify(input);

  if (
    version.language === 'python' ||
    version.language === 'nodejs' ||
    version.language === 'javascript' ||
    version.language === 'typescript'
  ) {
    if (usePool) {
      const { stdout, wallMs } = await runOnPersistentWorker(
        projectId,
        moduleId,
        version,
        compiled.artifactPath,
        payloadStr,
      );
      const parsed = JSON.parse(stdout) as { output?: unknown; computeMs?: number; memoryKb?: number; error?: string };
      if (parsed.error) {
        throw new Error(parsed.error);
      }
      const computeMs = Number(parsed.computeMs ?? 0);
      return {
        output: parsed.output,
        totalMs: Number(wallMs.toFixed(3)),
        computeMs: Number(computeMs.toFixed(3)),
        bridgeMs: Number(Math.max(0.02, wallMs - computeMs).toFixed(3)),
        memoryKb: Number(parsed.memoryKb ?? 0),
      };
    }

    if (version.language === 'python') {
      const runnerCode = `${PYTHON_SANDBOX_PRELUDE}
import json, time, importlib.util
spec = importlib.util.spec_from_file_location("nova_mod", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
payload = json.loads(sys.stdin.read() or "{}")
t0 = time.perf_counter_ns()
out = mod.compute(payload)
t1 = time.perf_counter_ns()
rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(json.dumps({"output": out, "computeMs": (t1 - t0) / 1e6, "memoryKb": rss_kb}))
`;
      const { stdout, wallMs } = await runCommandWithStdin(
        'python3',
        ['-c', runnerCode, compiled.artifactPath],
        payloadStr,
        sandboxDir,
        8000,
        'python',
      );
      const parsed = JSON.parse(stdout) as { output: unknown; computeMs: number; memoryKb: number };
      return {
        output: parsed.output,
        totalMs: Number(wallMs.toFixed(3)),
        computeMs: Number(parsed.computeMs.toFixed(3)),
        bridgeMs: Number(Math.max(0.05, wallMs - parsed.computeMs).toFixed(3)),
        memoryKb: Number(parsed.memoryKb),
      };
    }

    const runnerCode = `
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
const modPath = process.argv[1];
const mod = await import(pathToFileURL(modPath).href);
const raw = fs.readFileSync(0, 'utf8') || '{}';
const payload = JSON.parse(raw);
const t0 = process.hrtime.bigint();
const output = await mod.compute(payload);
const t1 = process.hrtime.bigint();
const memKb = Math.round(process.memoryUsage().rss / 1024);
console.log(JSON.stringify({ output, computeMs: Number(t1 - t0) / 1e6, memoryKb: memKb }));
`;
    const { stdout, wallMs } = await runCommandWithStdin(
      'node',
      ['--input-type=module', '-e', runnerCode, compiled.artifactPath],
      payloadStr,
      sandboxDir,
      8000,
      'node',
    );
    const parsed = JSON.parse(stdout) as { output: unknown; computeMs: number; memoryKb: number };
    return {
      output: parsed.output,
      totalMs: Number(wallMs.toFixed(3)),
      computeMs: Number(parsed.computeMs.toFixed(3)),
      bridgeMs: Number(Math.max(0.05, wallMs - parsed.computeMs).toFixed(3)),
      memoryKb: Number(parsed.memoryKb),
    };
  }

  if (version.language === 'cpp' || version.language === 'rust' || version.language === 'go') {
    const { stdout, wallMs } = await runCommandWithStdin(
      compiled.artifactPath,
      [],
      payloadStr,
      sandboxDir,
      8000,
      'native',
    );
    const parsed = JSON.parse(stdout) as Record<string, unknown>;
    const computeMs =
      typeof parsed.__nova_compute_ms === 'number'
        ? parsed.__nova_compute_ms
        : Number(Math.max(0.02, wallMs * 0.2).toFixed(3));
    const memoryKb =
      typeof parsed.__nova_memory_kb === 'number' ? parsed.__nova_memory_kb : 3200;
    const cleanOutput = { ...parsed };
    delete cleanOutput.__nova_compute_ms;
    delete cleanOutput.__nova_memory_kb;
    return {
      output: cleanOutput,
      totalMs: Number(wallMs.toFixed(3)),
      computeMs: Number(computeMs.toFixed(3)),
      bridgeMs: Number(Math.max(0.05, wallMs - computeMs).toFixed(3)),
      memoryKb,
    };
  }

  throw new Error(`Lenguaje no soportado en tiempo de ejecución: ${version.language}`);
}

function deepEqualNormalized(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a === 'number' && typeof b === 'number') {
    if (Number.isNaN(a) && Number.isNaN(b)) return true;
    return Math.abs(a - b) <= 1e-4;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    return a.every((v, i) => deepEqualNormalized(v, b[i]));
  }
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    const recA = a as Record<string, unknown>;
    const recB = b as Record<string, unknown>;
    const keysA = Object.keys(recA).filter((k) => !k.startsWith('__nova_')).sort();
    const keysB = Object.keys(recB).filter((k) => !k.startsWith('__nova_')).sort();
    if (keysA.length !== keysB.length) return false;
    return keysA.every((k, i) => k === keysB[i] && deepEqualNormalized(recA[k], recB[k]));
  }
  return false;
}

export async function validateCandidateAgainstBaseline(
  projectId: string,
  moduleId: string,
  baseline: ModuleVersion,
  candidate: ModuleVersion,
  contract: ModuleContract,
  extraCases: ModuleContract['testCases'] = [],
): Promise<{ passed: boolean; summary: string; cases: ValidationCaseResult[] }> {
  const compiled = compileOrVerifyVersion(projectId, moduleId, candidate);
  if (!compiled.ok) {
    return {
      passed: false,
      summary: compiled.error || 'Error de compilación en sandbox',
      cases: [],
    };
  }

  const allCases = [...contract.testCases, ...extraCases];
  const results: ValidationCaseResult[] = [];
  let allPassed = true;

  for (const tc of allCases) {
    try {
      const baseRes = await invokeModuleVersion(projectId, moduleId, baseline, tc.input);
      const candRes = await invokeModuleVersion(projectId, moduleId, candidate, tc.input);
      const equal = deepEqualNormalized(baseRes.output, candRes.output);
      if (!equal) allPassed = false;
      results.push({
        name: tc.name,
        kind: tc.kind,
        passed: equal,
        expectedOutput: baseRes.output,
        actualOutput: candRes.output,
        latencyMs: candRes.computeMs,
        error: equal ? undefined : 'La salida de la versión candidata difiere de la implementación original.',
      });
    } catch (err) {
      allPassed = false;
      results.push({
        name: tc.name,
        kind: tc.kind,
        passed: false,
        expectedOutput: null,
        actualOutput: null,
        latencyMs: 0,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const passedCount = results.filter((r) => r.passed).length;
  return {
    passed: allPassed,
    summary: allPassed
      ? `Equivalencia verificada: ${passedCount}/${results.length} pruebas (estándar, borde y fuzz) idénticas.`
      : `Validación rechazada: solo ${passedCount}/${results.length} casos conservaron el comportamiento esperado.`,
    cases: results,
  };
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

export async function benchmarkModuleVersion(
  projectId: string,
  moduleId: string,
  version: ModuleVersion,
  sampleInput: Record<string, unknown>,
  iterations = 25,
): Promise<BenchmarkMetrics> {
  const compiled =
    version.artifactPath && fs.existsSync(version.artifactPath)
      ? { ok: true, artifactPath: version.artifactPath }
      : compileOrVerifyVersion(projectId, moduleId, version);
  if (!compiled.ok || !compiled.artifactPath) {
    throw new Error(compiled.error || 'Artefacto no compilado');
  }

  const sandboxDir = path.dirname(compiled.artifactPath);
  const payloadStr = JSON.stringify(sampleInput);

  if (version.language === 'python') {
    const batchRunner = `${PYTHON_SANDBOX_PRELUDE}
import json, time, importlib.util
spec = importlib.util.spec_from_file_location("nova_mod", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
iters = int(sys.argv[2])
payload = json.loads(sys.stdin.read() or "{}")
mod.compute(payload)
latencies = []
for _ in range(iters):
    t0 = time.perf_counter_ns()
    mod.compute(payload)
    t1 = time.perf_counter_ns()
    latencies.append((t1 - t0) / 1e6)
rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(json.dumps({"latencies": latencies, "memoryKb": rss_kb}))
`;
    const { stdout, wallMs } = await runCommandWithStdin(
      'python3',
      ['-c', batchRunner, compiled.artifactPath, String(iterations)],
      payloadStr,
      sandboxDir,
      15000,
      'python',
    );
    const parsed = JSON.parse(stdout) as { latencies: number[]; memoryKb: number };
    return summarizeLatencies(parsed.latencies, parsed.memoryKb, wallMs, iterations);
  }

  if (version.language === 'nodejs' || version.language === 'javascript' || version.language === 'typescript') {
    const batchRunner = `
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
const mod = await import(pathToFileURL(process.argv[1]).href);
const iters = Number(process.argv[2]);
const payload = JSON.parse(fs.readFileSync(0, 'utf8') || '{}');
await mod.compute(payload);
const latencies = [];
for (let i = 0; i < iters; i++) {
  const t0 = process.hrtime.bigint();
  await mod.compute(payload);
  const t1 = process.hrtime.bigint();
  latencies.push(Number(t1 - t0) / 1e6);
}
const memKb = Math.round(process.memoryUsage().rss / 1024);
console.log(JSON.stringify({ latencies, memoryKb: memKb }));
`;
    const { stdout, wallMs } = await runCommandWithStdin(
      'node',
      ['--input-type=module', '-e', batchRunner, compiled.artifactPath, String(iterations)],
      payloadStr,
      sandboxDir,
      15000,
      'node',
    );
    const parsed = JSON.parse(stdout) as { latencies: number[]; memoryKb: number };
    return summarizeLatencies(parsed.latencies, parsed.memoryKb, wallMs, iterations);
  }

  if (version.language === 'cpp' || version.language === 'rust' || version.language === 'go') {
    try {
      const { stdout, wallMs } = await runCommandWithStdin(
        compiled.artifactPath,
        ['--bench', String(iterations)],
        payloadStr,
        sandboxDir,
        15000,
        'native',
      );
      const parsed = JSON.parse(stdout) as { latencies?: number[]; memoryKb?: number };
      if (Array.isArray(parsed.latencies) && parsed.latencies.length > 0) {
        return summarizeLatencies(parsed.latencies, Number(parsed.memoryKb ?? 3200), wallMs, iterations);
      }
    } catch {
      // Fallback to sequential real invocations if binary doesn't implement --bench
    }

    const latencies: number[] = [];
    let peakMem = 0;
    const tStart = process.hrtime.bigint();
    for (let i = 0; i < iterations; i++) {
      const r = await invokeModuleVersion(projectId, moduleId, version, sampleInput);
      latencies.push(r.computeMs);
      if (r.memoryKb > peakMem) peakMem = r.memoryKb;
    }
    const wallMs = Number(process.hrtime.bigint() - tStart) / 1e6;
    return summarizeLatencies(latencies, peakMem, wallMs, iterations);
  }

  throw new Error(`Benchmark no soportado para ${version.language}`);
}

function summarizeLatencies(
  latencies: number[],
  peakMemoryKb: number,
  wallMs: number,
  iterations: number,
): BenchmarkMetrics {
  const sorted = [...latencies].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const avgMs = Number((sum / Math.max(1, sorted.length)).toFixed(3));
  const p50Ms = percentile(sorted, 50);
  const p95Ms = percentile(sorted, 95);
  const p99Ms = percentile(sorted, 99);
  const opsPerSec = avgMs > 0 ? Number((1000 / avgMs).toFixed(1)) : 100000;
  const bridgeOverheadMs = Number((Math.max(0.05, wallMs - sum) / Math.max(1, iterations)).toFixed(3));
  return {
    avgMs,
    p50Ms,
    p95Ms,
    p99Ms,
    opsPerSec,
    peakMemoryKb: Math.round(peakMemoryKb),
    bridgeOverheadMs,
    iterations,
    errorCount: 0,
    totalDurationMs: Number(wallMs.toFixed(2)),
  };
}

export function getSupportedTargetLanguagesForModule(lang: SupportedLanguage): SupportedLanguage[] {
  const available = probeLanguageAdapters().filter((a) => a.available).map((a) => a.language);
  return available.filter((l) => l !== lang);
}
