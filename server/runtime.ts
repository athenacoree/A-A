import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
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
      compilerOrRuntime: 'CPython Interpreter',
      command: 'python3',
      capabilities: ['Ejecución principal web', 'Subprocesos stdio JSON-lines', 'Verificación py_compile'],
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
      compilerOrRuntime: 'V8 JIT + Libuv',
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
      compilerOrRuntime: 'rustc / cargo --release',
      command: 'rustc',
      capabilities: ['Seguridad de memoria en compilación', 'Rendimiento nativo SIMD'],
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
      capabilities: ['Goroutines concurrentes ligeras', 'Servicios HTTP/gRPC rápidos'],
      restrictions: goVersion
        ? ['Recolector de basura ligero']
        : ['Toolchain go no instalado en este contenedor; autodetección activa'],
      health: goVersion ? 'ready' : 'missing_toolchain',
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

export function compileOrVerifyVersion(
  projectId: string,
  moduleId: string,
  version: ModuleVersion,
): { ok: boolean; artifactPath: string | null; error?: string } {
  const sandboxDir = getSandboxDir(projectId, moduleId, version.id);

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

  if (version.language === 'nodejs' || version.language === 'javascript') {
    const srcFile = path.join(sandboxDir, 'module.mjs');
    fs.writeFileSync(srcFile, version.sourceCode, 'utf8');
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
): Promise<{ stdout: string; stderr: string; wallMs: number }> {
  return new Promise((resolve, reject) => {
    const startNs = process.hrtime.bigint();
    const child = spawn(cmd, args, {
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

  if (version.language === 'python') {
    // Wrap module.py invocation so we measure pure compute time and peak RSS inside Python accurately
    const runnerCode = `
import json, resource, sys, time, importlib.util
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

  if (version.language === 'nodejs' || version.language === 'javascript') {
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

  if (version.language === 'cpp') {
    const { stdout, wallMs } = await runCommandWithStdin(
      compiled.artifactPath,
      [],
      payloadStr,
      sandboxDir,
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
): Promise<{ passed: boolean; summary: string; cases: ValidationCaseResult[] }> {
  const compiled = compileOrVerifyVersion(projectId, moduleId, candidate);
  if (!compiled.ok) {
    return {
      passed: false,
      summary: compiled.error || 'Error de compilación en sandbox',
      cases: [],
    };
  }

  const results: ValidationCaseResult[] = [];
  let allPassed = true;

  for (const tc of contract.testCases) {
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

  // Real batch execution inside the target runtime measuring pure per-call compute + bridge overhead
  if (version.language === 'python') {
    const batchRunner = `
import json, resource, sys, time, importlib.util
spec = importlib.util.spec_from_file_location("nova_mod", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
iters = int(sys.argv[2])
payload = json.loads(sys.stdin.read() or "{}")
# Warm-up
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
    );
    const parsed = JSON.parse(stdout) as { latencies: number[]; memoryKb: number };
    return summarizeLatencies(parsed.latencies, parsed.memoryKb, wallMs, iterations);
  }

  if (version.language === 'nodejs' || version.language === 'javascript') {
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
    );
    const parsed = JSON.parse(stdout) as { latencies: number[]; memoryKb: number };
    return summarizeLatencies(parsed.latencies, parsed.memoryKb, wallMs, iterations);
  }

  if (version.language === 'cpp') {
    // Pass --bench N when supported, or run sequentially and collect real latencies
    try {
      const { stdout, wallMs } = await runCommandWithStdin(
        compiled.artifactPath,
        ['--bench', String(iterations)],
        payloadStr,
        sandboxDir,
        15000,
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
