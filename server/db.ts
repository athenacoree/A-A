import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  AuditEntry,
  DependencyFinding,
  ModuleRecord,
  ModuleVersion,
  OptimizationProposal,
  ProfilerSample,
  ProjectRecord,
  SecurityEvent,
  TurboLayerState,
  WebOptimizationReport,
  LanguageWeights,
} from '../src/types.ts';

export const NOVA_DATA_DIR = path.resolve(process.cwd(), '.nova-data');
export const WORKSPACES_DIR = path.join(NOVA_DATA_DIR, 'workspaces');
export const SANDBOXES_DIR = path.join(NOVA_DATA_DIR, 'sandboxes');

fs.mkdirSync(NOVA_DATA_DIR, { recursive: true });
fs.mkdirSync(WORKSPACES_DIR, { recursive: true });
fs.mkdirSync(SANDBOXES_DIR, { recursive: true });

export const db = new DatabaseSync(path.join(NOVA_DATA_DIR, 'nova.db'));

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    origin TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    primary_language TEXT NOT NULL,
    detected_languages TEXT NOT NULL,
    manifests TEXT NOT NULL,
    governance_mode TEXT NOT NULL DEFAULT 'supervised',
    latency_threshold_ms REAL NOT NULL DEFAULT 35,
    min_improvement_percent REAL NOT NULL DEFAULT 25,
    turbo_state TEXT NOT NULL,
    language_weights TEXT,
    web_report TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sql_bench_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT NOT NULL,
    category TEXT NOT NULL,
    stock INTEGER NOT NULL,
    price REAL NOT NULL
  );

  CREATE TABLE IF NOT EXISTS modules (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    entry_function TEXT NOT NULL,
    description TEXT NOT NULL,
    workload_kind TEXT NOT NULL,
    primary_language TEXT NOT NULL,
    active_version_id TEXT NOT NULL,
    canary_version_id TEXT,
    canary_percent INTEGER NOT NULL DEFAULT 0,
    source_hash TEXT NOT NULL,
    compatibility_state TEXT NOT NULL DEFAULT 'synced',
    shared_state_key TEXT NOT NULL,
    depends_on TEXT NOT NULL,
    contract_json TEXT NOT NULL,
    last_avg_ms REAL,
    last_p95_ms REAL,
    last_memory_kb REAL,
    call_count INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS module_versions (
    id TEXT PRIMARY KEY,
    module_id TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    language TEXT NOT NULL,
    strategy TEXT NOT NULL,
    source_code TEXT NOT NULL,
    artifact_path TEXT,
    status TEXT NOT NULL,
    traffic_percent INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    notes TEXT NOT NULL,
    ai_assisted INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS dependency_findings (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    manifest_file TEXT NOT NULL,
    package_name TEXT NOT NULL,
    current_version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    severity TEXT NOT NULL,
    issue TEXT NOT NULL,
    recommended_alternative TEXT NOT NULL,
    estimated_gain TEXT NOT NULL,
    applied INTEGER NOT NULL DEFAULT 0,
    rollback_spec TEXT,
    install_status TEXT
  );

  CREATE TABLE IF NOT EXISTS proposals (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL,
    module_name TEXT NOT NULL,
    layer TEXT NOT NULL,
    title TEXT NOT NULL,
    detected_issue TEXT NOT NULL,
    root_cause TEXT NOT NULL,
    recommended_target TEXT NOT NULL,
    language_scores TEXT NOT NULL,
    conflict_group TEXT NOT NULL,
    depends_on_module_ids TEXT NOT NULL,
    expected_improvement TEXT NOT NULL,
    risks TEXT NOT NULL,
    preserve_contract TEXT NOT NULL,
    candidate_version_id TEXT,
    status TEXT NOT NULL,
    validation_passed INTEGER,
    validation_summary TEXT,
    validation_cases TEXT NOT NULL,
    baseline_metrics TEXT,
    candidate_metrics TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS profiler_samples (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    module_id TEXT NOT NULL,
    version_id TEXT NOT NULL,
    language TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    cause_category TEXT NOT NULL,
    total_ms REAL NOT NULL,
    compute_ms REAL NOT NULL,
    bridge_ms REAL NOT NULL,
    memory_kb REAL NOT NULL,
    payload_bytes INTEGER NOT NULL,
    status_code INTEGER NOT NULL,
    cache_status TEXT NOT NULL,
    compression_ratio REAL NOT NULL,
    protocol TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    module_id TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    summary TEXT NOT NULL,
    details TEXT NOT NULL,
    can_rollback INTEGER NOT NULL DEFAULT 0,
    rollback_target_version_id TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS security_events (
    id TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    message TEXT NOT NULL,
    target TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
`);

export function sha256(text: string): string {
  return crypto.createHash('sha256').update(text).digest('hex').slice(0, 16);
}

export function defaultTurboState(): TurboLayerState {
  return {
    httpPooling: true,
    httpCompression: true,
    httpCoalescing: true,
    cacheEnabled: true,
    cacheTtlMs: 30000,
    cacheMaxMb: 64,
    webOptimizerEnabled: false,
    networkDnsCache: true,
    shieldRateLimit: true,
    shieldAntiSsrf: true,
    aiOptionalEnabled: false,
  };
}

export function defaultLanguageWeights(): LanguageWeights {
  return {
    speed: 35,
    concurrency: 25,
    memory: 15,
    compatibility: 15,
    maintainability: 10,
  };
}

// Ensure older local DB files get newer columns safely
for (const alterSql of [
  'ALTER TABLE projects ADD COLUMN language_weights TEXT',
  "ALTER TABLE projects ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'local-admin'",
  'ALTER TABLE dependency_findings ADD COLUMN rollback_spec TEXT',
  'ALTER TABLE dependency_findings ADD COLUMN install_status TEXT',
  "ALTER TABLE audit_logs ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'admin:primary'",
  "ALTER TABLE security_events ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'admin:primary'",
  'ALTER TABLE operation_records ADD COLUMN stage_log_json TEXT',
  'ALTER TABLE operation_records ADD COLUMN idempotency_key TEXT',
  'ALTER TABLE operation_records ADD COLUMN plan_hash TEXT',
]) {
  try {
    db.exec(alterSql);
  } catch {
    // Column already exists
  }
}

// Migrate legacy placeholder 'local-admin' reference project ownership without mixing OAuth users
try {
  db.prepare("UPDATE projects SET owner_id = 'admin:primary' WHERE owner_id = 'local-admin'").run();
} catch {
  // Ignore on fresh DB
}

db.exec(`
  CREATE TABLE IF NOT EXISTS audit_chain (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT UNIQUE NOT NULL,
    owner_id TEXT NOT NULL DEFAULT 'local-admin',
    project_id TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS provider_connections (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL DEFAULT 'local-admin',
    provider TEXT NOT NULL,
    account_login TEXT NOT NULL,
    account_avatar_url TEXT,
    auth_mode TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    encrypted_token TEXT,
    memory_ref TEXT,
    key_version INTEGER,
    status TEXT NOT NULL,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS managed_installations (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL DEFAULT 'local-admin',
    connection_id TEXT,
    repo_full_name TEXT NOT NULL,
    mode TEXT NOT NULL,
    execution_mode TEXT NOT NULL,
    detected_host TEXT NOT NULL,
    verification_level TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    default_branch TEXT NOT NULL,
    active_branch TEXT,
    backup_branch TEXT,
    pr_url TEXT,
    public_url TEXT,
    installed_version TEXT NOT NULL,
    managed_hashes_json TEXT NOT NULL,
    last_verified_at TEXT,
    last_status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS operation_records (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL DEFAULT 'local-admin',
    installation_id TEXT,
    operation_type TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    execution_target TEXT NOT NULL,
    resource_estimate TEXT NOT NULL,
    backup_ref TEXT,
    user_confirmed INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    result_json TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
  );

  CREATE TABLE IF NOT EXISTS update_snapshots (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL DEFAULT 'local-admin',
    installation_id TEXT NOT NULL,
    from_version TEXT NOT NULL,
    to_version TEXT NOT NULL,
    previous_files_json TEXT NOT NULL,
    compatibility_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS external_site_audits (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL DEFAULT 'local-admin',
    target_url TEXT NOT NULL,
    final_url TEXT NOT NULL,
    level TEXT NOT NULL,
    measured_json TEXT NOT NULL,
    estimates_json TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    zip_path TEXT,
    zip_token_hash TEXT,
    zip_expires_at TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS benchmark_runs (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL DEFAULT 'local-admin',
    project_id TEXT,
    label TEXT NOT NULL,
    phase TEXT NOT NULL,
    environment TEXT NOT NULL,
    protocol TEXT NOT NULL,
    encoding TEXT NOT NULL,
    raw_bytes INTEGER NOT NULL,
    wire_bytes INTEGER NOT NULL,
    p50_ms REAL NOT NULL,
    p95_ms REAL NOT NULL,
    p99_ms REAL NOT NULL,
    samples_count INTEGER NOT NULL,
    data_kind TEXT NOT NULL DEFAULT 'measured',
    notes TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS automation_tasks (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL DEFAULT 'local-admin',
    name TEXT NOT NULL,
    task_kind TEXT NOT NULL,
    execution_target TEXT NOT NULL,
    interval_ms INTEGER,
    cron_expr TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    last_status TEXT,
    last_message TEXT,
    config_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS system_backups (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL DEFAULT 'local-admin',
    label TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256_checksum TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    row_counts_json TEXT NOT NULL,
    recovery_verified INTEGER NOT NULL DEFAULT 0,
    recovery_verified_at TEXT,
    recovery_details TEXT,
    created_at TEXT NOT NULL
  );
`);

export const DEFAULT_OWNER_ID = 'admin:primary';
export const PRIMARY_ADMIN_OWNER_ID = 'admin:primary';

// Note: audit_chain is a tamper-evident SHA-256 hash-chained log inside SQLite,
// NOT hardware-enforced or externally immutable storage. Someone with full OS/DB write
// access could rewrite the entire chain from genesis unless checkpoints are exported off-host.

function computeAuditEntryHash(input: {
  ownerId: string;
  projectId: string | null;
  actor: string;
  action: string;
  summary: string;
  detailsJson: string;
  prevHash: string;
  createdAt: string;
}): string {
  const canonical = JSON.stringify([
    input.prevHash,
    input.createdAt,
    input.ownerId,
    input.projectId,
    input.actor,
    input.action,
    input.summary,
    input.detailsJson,
  ]);
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function appendChainedAudit(input: {
  id?: string;
  ownerId?: string;
  projectId?: string | null;
  actor: string;
  action: string;
  summary: string;
  details: string | Record<string, unknown>;
  createdAt?: string;
}): { id: string; entryHash: string; prevHash: string; createdAt: string } {
  const ownerId = input.ownerId || DEFAULT_OWNER_ID;
  const projectId = input.projectId ?? null;
  const createdAt = input.createdAt || new Date().toISOString();
  const id = input.id || `chn_${crypto.randomUUID().slice(0, 12)}`;
  const detailsJson = typeof input.details === 'string' ? input.details : JSON.stringify(input.details);

  const prevRow = db.prepare('SELECT entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1').get();
  const prevHash = prevRow ? String(prevRow.entry_hash) : 'GENESIS_00000000000000000000000000000000';
  const entryHash = computeAuditEntryHash({
    ownerId,
    projectId,
    actor: input.actor,
    action: input.action,
    summary: input.summary,
    detailsJson,
    prevHash,
    createdAt,
  });

  db.prepare(`
    INSERT INTO audit_chain (id, owner_id, project_id, actor, action, summary, details_json, prev_hash, entry_hash, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, ownerId, projectId, input.actor, input.action, input.summary, detailsJson, prevHash, entryHash, createdAt);

  return { id, entryHash, prevHash, createdAt };
}

export interface AuditChainVerification {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  brokenId: string | null;
  reason: string | null;
  verifiedAt: string;
}

export function verifyAuditChain(): AuditChainVerification {
  const rows = db.prepare('SELECT * FROM audit_chain ORDER BY seq ASC').all();
  let expectedPrev = 'GENESIS_00000000000000000000000000000000';

  for (const row of rows) {
    const seq = Number(row.seq);
    const id = String(row.id);
    const prevHash = String(row.prev_hash);
    if (prevHash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seq,
        brokenId: id,
        reason: `Ruptura de enlace hash en seq=${seq}: se esperaba ${expectedPrev.slice(0, 12)}... y se encontró ${prevHash.slice(0, 12)}...`,
        verifiedAt: new Date().toISOString(),
      };
    }
    const recomputed = computeAuditEntryHash({
      ownerId: String(row.owner_id),
      projectId: row.project_id ? String(row.project_id) : null,
      actor: String(row.actor),
      action: String(row.action),
      summary: String(row.summary),
      detailsJson: String(row.details_json),
      prevHash,
      createdAt: String(row.created_at),
    });
    const storedHash = String(row.entry_hash);
    if (recomputed !== storedHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seq,
        brokenId: id,
        reason: `Alteración de contenido detectada en seq=${seq} (id=${id}).`,
        verifiedAt: new Date().toISOString(),
      };
    }
    expectedPrev = storedHash;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    brokenAtSeq: null,
    brokenId: null,
    reason: null,
    verifiedAt: new Date().toISOString(),
  };
}

export function assertOwnerAccess(resourceOwnerId: string, requestOwnerId: string): void {
  if (resourceOwnerId !== requestOwnerId) {
    throw new Error('Acceso denegado: el recurso pertenece a otro usuario o ámbito.');
  }
}

export function getLanguageWeights(projectId: string): LanguageWeights {
  const row = db.prepare('SELECT language_weights FROM projects WHERE id = ?').get(projectId);
  if (row && row.language_weights) {
    try {
      return { ...defaultLanguageWeights(), ...JSON.parse(String(row.language_weights)) };
    } catch {
      return defaultLanguageWeights();
    }
  }
  return defaultLanguageWeights();
}

export function seedSqlBenchItems(): void {
  const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM sql_bench_items').get();
  if (countRow && Number(countRow.cnt) >= 8000) return;
  db.exec('BEGIN IMMEDIATE');
  try {
    const insert = db.prepare(
      'INSERT INTO sql_bench_items (sku, category, stock, price) VALUES (?, ?, ?, ?)',
    );
    const categories = ['electronics', 'apparel', 'home', 'books', 'sports', 'office'];
    for (let i = 0; i < 8000; i++) {
      insert.run(
        `SKU-${10000 + i}`,
        categories[i % categories.length],
        (i * 7) % 120,
        Number((9.5 + (i % 90) * 1.35).toFixed(2)),
      );
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function deleteProjectById(projectId: string, ownerId?: string): boolean {
  if (projectId === 'py-commerce-engine') {
    throw new Error('El proyecto de referencia base no se puede eliminar; puedes reiniciarlo o importar otros.');
  }
  const existing = ownerId
    ? db.prepare('SELECT workspace_path FROM projects WHERE id = ? AND owner_id = ?').get(projectId, ownerId)
    : db.prepare('SELECT workspace_path FROM projects WHERE id = ?').get(projectId);
  if (!existing) return false;
  if (ownerId) {
    db.prepare('DELETE FROM projects WHERE id = ? AND owner_id = ?').run(projectId, ownerId);
  } else {
    db.prepare('DELETE FROM projects WHERE id = ?').run(projectId);
  }
  const wsPath = path.join(WORKSPACES_DIR, projectId);
  const sbPath = path.join(SANDBOXES_DIR, projectId);
  if (fs.existsSync(wsPath)) fs.rmSync(wsPath, { recursive: true, force: true });
  if (fs.existsSync(sbPath)) fs.rmSync(sbPath, { recursive: true, force: true });
  return true;
}

export function addAuditLog(
  entry: Omit<AuditEntry, 'id' | 'createdAt'>,
  ownerId = DEFAULT_OWNER_ID,
): AuditEntry {
  const full: AuditEntry = {
    ...entry,
    id: `aud_${crypto.randomUUID().slice(0, 8)}`,
    createdAt: new Date().toISOString(),
  };
  db.prepare(`
    INSERT INTO audit_logs (id, owner_id, project_id, module_id, actor, action, summary, details, can_rollback, rollback_target_version_id, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    full.id,
    ownerId,
    full.projectId,
    full.moduleId,
    full.actor,
    full.action,
    full.summary,
    full.details,
    full.canRollback ? 1 : 0,
    full.rollbackTargetVersionId ?? null,
    full.createdAt,
  );
  appendChainedAudit({
    id: `chn_${full.id}`,
    ownerId,
    projectId: full.projectId,
    actor: full.actor,
    action: full.action,
    summary: full.summary,
    details: full.details,
    createdAt: full.createdAt,
  });
  return full;
}

export function addSecurityEvent(
  event: Omit<SecurityEvent, 'id' | 'createdAt'>,
  ownerId = DEFAULT_OWNER_ID,
): SecurityEvent {
  const full: SecurityEvent = {
    ...event,
    id: `sec_${crypto.randomUUID().slice(0, 8)}`,
    createdAt: new Date().toISOString(),
  };
  db.prepare(`
    INSERT INTO security_events (id, owner_id, severity, category, message, target, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(full.id, ownerId, full.severity, full.category, full.message, full.target, full.createdAt);
  return full;
}

export function recordProfilerSample(sample: Omit<ProfilerSample, 'id' | 'createdAt'>): ProfilerSample {
  const full: ProfilerSample = {
    ...sample,
    id: `prof_${crypto.randomUUID().slice(0, 8)}`,
    createdAt: new Date().toISOString(),
  };
  db.prepare(`
    INSERT INTO profiler_samples (
      id, project_id, module_id, version_id, language, endpoint, cause_category,
      total_ms, compute_ms, bridge_ms, memory_kb, payload_bytes, status_code,
      cache_status, compression_ratio, protocol, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    full.id,
    full.projectId,
    full.moduleId,
    full.versionId,
    full.language,
    full.endpoint,
    full.causeCategory,
    full.totalMs,
    full.computeMs,
    full.bridgeMs,
    full.memoryKb,
    full.payloadBytes,
    full.statusCode,
    full.cacheStatus,
    full.compressionRatio,
    full.protocol,
    full.createdAt,
  );
  return full;
}

function createRealPngAsset(outPath: string, width: number, height: number, gradStart: string, gradEnd: string, label: string): void {
  if (fs.existsSync(outPath) && fs.statSync(outPath).size > 200) return;
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  try {
    execFileSync(
      'convert',
      [
        '-size',
        `${width}x${height}`,
        `gradient:${gradStart}-${gradEnd}`,
        '-gravity',
        'center',
        '-fill',
        'white',
        '-pointsize',
        String(Math.max(18, Math.round(height / 10))),
        '-annotate',
        '+0+0',
        label,
        outPath,
      ],
      { stdio: 'ignore', timeout: 5000 },
    );
    return;
  } catch {
    // Minimal deterministic valid PNG fallback (solid RGBA via ffmpeg or raw header)
    try {
      execFileSync(
        'ffmpeg',
        ['-y', '-f', 'lavfi', '-i', `color=c=${gradStart}:s=${width}x${height}`, '-frames:v', '1', outPath],
        { stdio: 'ignore', timeout: 5000 },
      );
      return;
    } catch {
      // 1x1 valid PNG fallback if neither image tool exists
      const fallbackPng = Buffer.from(
        'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
        'base64',
      );
      fs.writeFileSync(outPath, fallbackPng);
    }
  }
}

export function ensureReferenceWebAssets(wsPath = path.join(WORKSPACES_DIR, 'py-commerce-engine')): void {
  const webDir = path.join(wsPath, 'public');
  const assetsDir = path.join(webDir, 'assets');
  fs.mkdirSync(assetsDir, { recursive: true });

  const sampleHtml = `<!doctype html>
<html lang="es">
  <head>
    <meta charset="UTF-8" />
    <title>Storefront Python — Catálogo</title>
    <link rel="stylesheet" href="assets/styles.css" />
    <script src="assets/vendor-legacy.js"></script>
    <script src="assets/app.js"></script>
  </head>
  <body>
    <main id="catalog-root">
      <!-- Encabezado principal del catálogo -->
      <h1>Catálogo Principal PyCommerce</h1>
      <p>Ejemplo storefront servido directamente desde el workspace real.</p>
      <img src="assets/hero-banner.png" width="1200" height="480" alt="Banner" />
      <img src="assets/product-1.png" width="600" height="600" alt="Producto 1" />
      <img src="assets/product-2.png" width="600" height="600" alt="Producto 2" />
    </main>
  </body>
</html>
`;

  const sampleCss = `/* Hoja de estilos sin minificar del proyecto Python */
body {
  margin: 0;
  padding: 0;
  font-family: system-ui, -apple-system, sans-serif;
  background-color: #f8fafc;
  color: #0f172a;
}

.unused-legacy-modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.72);
  display: none;
}

#catalog-root {
  max-width: 1120px;
  margin: 0 auto;
  padding: 32px 24px;
}

#catalog-root img {
  max-width: 100%;
  height: auto;
  border-radius: 8px;
}
`;

  const vendorJs = `// Librería auxiliar del catálogo sin minificar (se carga antes de app.js)
var NovaCatalogVendor = (function () {
  var defaultCurrency = 'USD';
  function normalizePrice(value) {
    var num = Number(value || 0);
    return Number.isFinite(num) ? num : 0;
  }
  return {
    defaultCurrency: defaultCurrency,
    normalizePrice: normalizePrice,
  };
})();
`;

  const sampleJs = `// Script principal sin minificar con helpers repetidos y código muerto
function formatCatalogCurrency(amount, currencySymbol) {
  var symbol = currencySymbol || (typeof NovaCatalogVendor !== 'undefined' ? NovaCatalogVendor.defaultCurrency : '$');
  var normalized = Number(amount || 0).toFixed(2);
  return symbol + ' ' + normalized;
}

function deadLegacyTracker(eventPayload) {
  if (false) {
    console.log('never-runs', eventPayload);
  }
}

function initStorefrontCatalog(items) {
  var list = Array.isArray(items) ? items : [];
  var total = 0;
  for (var i = 0; i < list.length; i++) {
    var val = typeof NovaCatalogVendor !== 'undefined' ? NovaCatalogVendor.normalizePrice(list[i].price) : Number(list[i].price || 0);
    total += val;
  }
  return {
    count: list.length,
    formattedTotal: formatCatalogCurrency(total, 'USD'),
  };
}
`;

  const indexPath = path.join(webDir, 'index.html');
  if (!fs.existsSync(indexPath) || fs.readFileSync(indexPath, 'utf8').includes('href="/assets/styles.css"')) {
    fs.writeFileSync(indexPath, sampleHtml, 'utf8');
  }
  if (!fs.existsSync(path.join(assetsDir, 'styles.css'))) {
    fs.writeFileSync(path.join(assetsDir, 'styles.css'), sampleCss, 'utf8');
  }
  if (!fs.existsSync(path.join(assetsDir, 'vendor-legacy.js'))) {
    fs.writeFileSync(path.join(assetsDir, 'vendor-legacy.js'), vendorJs, 'utf8');
  }
  if (!fs.existsSync(path.join(assetsDir, 'app.js'))) {
    fs.writeFileSync(path.join(assetsDir, 'app.js'), sampleJs, 'utf8');
  }
  createRealPngAsset(path.join(assetsDir, 'hero-banner.png'), 1200, 480, '#1e3a8a', '#0ea5e9', 'PyCommerce Banner');
  createRealPngAsset(path.join(assetsDir, 'product-1.png'), 600, 600, '#0f766e', '#14b8a6', 'Product 01');
  createRealPngAsset(path.join(assetsDir, 'product-2.png'), 600, 600, '#334155', '#64748b', 'Product 02');
}

export function seedReferenceProject(): void {
  seedSqlBenchItems();
  const projectId = 'py-commerce-engine';
  const wsPath = path.join(WORKSPACES_DIR, projectId);
  const existing = db.prepare('SELECT id FROM projects WHERE id = ?').get(projectId);
  if (existing) {
    ensureReferenceWebAssets(wsPath);
    return;
  }

  const pySrcDir = path.join(wsPath, 'app');
  const webDir = path.join(wsPath, 'public');
  fs.mkdirSync(pySrcDir, { recursive: true });
  fs.mkdirSync(webDir, { recursive: true });

  const scoringPythonCode = `import json
import sys

def compute(payload):
    """Calcula puntuacion ponderada y matriz de afinidad para catalogo."""
    values = payload.get("values", [])
    weights = payload.get("weights", [])
    rounds = int(payload.get("rounds", 120))
    if not values:
        return {"score": 0.0, "checksum": 0, "topIndex": -1, "count": 0}

    n = len(values)
    w_len = len(weights) if weights else 1
    total = 0.0
    best_idx = 0
    best_val = -1e18

    for r in range(rounds):
        acc = 0.0
        for i in range(n):
            w = weights[i % w_len] if weights else 1.0
            v = float(values[i])
            term = (v * w) + ((i + 1) * 0.0013) - ((r % 7) * 0.0007)
            acc += term
            if r == rounds - 1 and term > best_val:
                best_val = term
                best_idx = i
        total += acc

    checksum = int(abs(round(total * 100.0))) % 1000003
    return {
        "score": round(total / max(1, rounds), 6),
        "checksum": checksum,
        "topIndex": best_idx,
        "count": n,
    }

if __name__ == "__main__":
    raw = sys.stdin.read().strip() or "{}"
    data = json.loads(raw)
    print(json.dumps(compute(data)))
`;

  const searchPythonCode = `import json
import sys

def compute(payload):
    """Detecta coincidencias entre SKUs solicitados y catalogo mediante busqueda lineal O(n*m)."""
    catalog = payload.get("catalog", [])
    queries = payload.get("queries", [])
    matched = []
    # Patron O(n*m) intencionalmente lento en listas grandes
    for q in queries:
        found = False
        for item in catalog:
            if item == q:
                found = True
                break
        if found:
            matched.append(q)
    return {
        "matched": matched,
        "matchCount": len(matched),
        "scannedItems": len(catalog) * len(queries),
    }

if __name__ == "__main__":
    raw = sys.stdin.read().strip() or "{}"
    data = json.loads(raw)
    print(json.dumps(compute(data)))
`;

  const catalogPythonCode = `import json
import sys

def compute(payload):
    """Agrupa y serializa resumen de inventario usando json estandar de Python."""
    items = payload.get("items", [])
    min_stock = int(payload.get("minStock", 5))
    filtered = []
    total_value = 0.0
    for item in items:
        qty = int(item.get("qty", 0))
        price = float(item.get("price", 0.0))
        if qty >= min_stock:
            line_val = round(qty * price, 4)
            total_value += line_val
            filtered.append({
                "sku": str(item.get("sku", "")),
                "qty": qty,
                "lineValue": line_val,
            })
    # Simula serializacion repetitiva de json estandar
    encoded = json.dumps({"items": filtered, "totalValue": round(total_value, 4)})
    decoded = json.loads(encoded)
    return {
        "eligibleCount": len(decoded["items"]),
        "totalValue": decoded["totalValue"],
        "payloadBytes": len(encoded),
    }

if __name__ == "__main__":
    raw = sys.stdin.read().strip() or "{}"
    data = json.loads(raw)
    print(json.dumps(compute(data)))
`;

  const requirementsTxt = `fastapi==0.111.0
uvicorn==0.29.0
requests==2.28.1
jsonschema==4.17.3
`;

  fs.writeFileSync(path.join(pySrcDir, 'scoring.py'), scoringPythonCode, 'utf8');
  fs.writeFileSync(path.join(pySrcDir, 'inventory_search.py'), searchPythonCode, 'utf8');
  fs.writeFileSync(path.join(pySrcDir, 'catalog_serializer.py'), catalogPythonCode, 'utf8');
  fs.writeFileSync(path.join(wsPath, 'requirements.txt'), requirementsTxt, 'utf8');
  ensureReferenceWebAssets(wsPath);

  const now = new Date().toISOString();
  const turbo = defaultTurboState();

  db.prepare(`
    INSERT INTO projects (
      id, name, description, origin, workspace_path, primary_language, detected_languages,
      manifests, governance_mode, latency_threshold_ms, min_improvement_percent, turbo_state,
      web_report, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    projectId,
    'PyCommerce Engine (Python + Web)',
    'Aplicación web real en Python 3.11 con tres módulos críticos (cálculo matricial CPU-bound, búsqueda O(n*m) en inventario y serialización de catálogo) más assets web listos para optimizar con NOVA y NOVA TURBO.',
    'reference',
    wsPath,
    'python',
    JSON.stringify(['python', 'javascript']),
    JSON.stringify(['requirements.txt', 'public/index.html']),
    'supervised',
    25,
    25,
    JSON.stringify(turbo),
    null,
    now,
    now,
  );

  const largeValues = Array.from({ length: 450 }, (_, i) => Number((((i * 17) % 97) + 1.25).toFixed(2)));
  const largeWeights = [1.2, 0.85, 1.4, 0.95, 1.15];
  const largeCatalog = Array.from({ length: 1800 }, (_, i) => `SKU-${1000 + i}`);
  const largeQueries = Array.from({ length: 220 }, (_, i) => `SKU-${1000 + ((i * 13) % 2100)}`);
  const largeItems = Array.from({ length: 320 }, (_, i) => ({
    sku: `SKU-${2000 + i}`,
    qty: (i * 3) % 18,
    price: Number((12.5 + (i % 40) * 1.75).toFixed(2)),
  }));

  const modulesData: Array<{
    id: string;
    name: string;
    filePath: string;
    entryFunction: string;
    description: string;
    workloadKind: ModuleRecord['workloadKind'];
    sourceCode: string;
    sharedStateKey: string;
    dependsOn: string[];
    contract: ModuleRecord['contract'];
  }> = [
    {
      id: 'mod_order_scoring',
      name: 'order_pricing_matrix',
      filePath: 'app/scoring.py',
      entryFunction: 'compute',
      description: 'Cálculo intensivo de puntuación ponderada y afinidad sobre arreglos numéricos (CPU-bound).',
      workloadKind: 'cpu_bound',
      sourceCode: scoringPythonCode,
      sharedStateKey: 'pricing_engine',
      dependsOn: [],
      contract: {
        inputs: [
          { name: 'values', type: 'number[]', description: 'Valores numéricos del pedido o catálogo' },
          { name: 'weights', type: 'number[]', description: 'Pesos multiplicadores cíclicos' },
          { name: 'rounds', type: 'number', description: 'Iteraciones de evaluación' },
        ],
        outputs: [
          { name: 'score', type: 'number', description: 'Puntuación promedio normalizada' },
          { name: 'checksum', type: 'number', description: 'Suma de verificación determinista' },
          { name: 'topIndex', type: 'number', description: 'Índice con mayor contribución' },
          { name: 'count', type: 'number', description: 'Cantidad de elementos procesados' },
        ],
        sampleInput: { values: largeValues, weights: largeWeights, rounds: 180 },
        testCases: [
          { name: 'Caso estándar 5 elementos', kind: 'standard', input: { values: [10, 20, 30, 40, 50], weights: [1.1, 0.9], rounds: 10 } },
          { name: 'Lista vacía (borde)', kind: 'edge', input: { values: [], weights: [1.0], rounds: 5 } },
          { name: 'Valores negativos y ceros', kind: 'edge', input: { values: [-15.5, 0, 42.25, -3.1], weights: [0.5, 2.0], rounds: 8 } },
          { name: 'Carga media fuzz', kind: 'fuzz', input: { values: largeValues.slice(0, 80), weights: largeWeights, rounds: 25 } },
        ],
      },
    },
    {
      id: 'mod_inventory_search',
      name: 'inventory_sku_matcher',
      filePath: 'app/inventory_search.py',
      entryFunction: 'compute',
      description: 'Cruce de SKUs solicitados contra catálogo usando búsqueda lineal anidada O(n*m) optimizable dentro de Python.',
      workloadKind: 'search_lookup',
      sourceCode: searchPythonCode,
      sharedStateKey: 'inventory_read',
      dependsOn: [],
      contract: {
        inputs: [
          { name: 'catalog', type: 'string[]', description: 'Lista de SKUs disponibles' },
          { name: 'queries', type: 'string[]', description: 'SKUs consultados' },
        ],
        outputs: [
          { name: 'matched', type: 'string[]', description: 'SKUs encontrados en orden de consulta' },
          { name: 'matchCount', type: 'number', description: 'Total de coincidencias' },
        ],
        sampleInput: { catalog: largeCatalog, queries: largeQueries },
        testCases: [
          { name: 'Coincidencias parciales', kind: 'standard', input: { catalog: ['A1', 'B2', 'C3'], queries: ['C3', 'Z9', 'A1'] } },
          { name: 'Consultas vacías', kind: 'edge', input: { catalog: ['A1', 'B2'], queries: [] } },
          { name: 'Duplicados en consulta', kind: 'fuzz', input: { catalog: ['X', 'Y'], queries: ['X', 'X', 'W', 'Y'] } },
        ],
      },
    },
    {
      id: 'mod_catalog_serializer',
      name: 'catalog_json_aggregator',
      filePath: 'app/catalog_serializer.py',
      entryFunction: 'compute',
      description: 'Filtrado, cálculo de valor de inventario y serialización JSON repetitiva dependiente del inventario.',
      workloadKind: 'serialization',
      sourceCode: catalogPythonCode,
      sharedStateKey: 'inventory_read',
      dependsOn: ['mod_inventory_search'],
      contract: {
        inputs: [
          { name: 'items', type: 'object', description: 'Lista de artículos {sku, qty, price}' },
          { name: 'minStock', type: 'number', description: 'Umbral mínimo de inventario' },
        ],
        outputs: [
          { name: 'eligibleCount', type: 'number', description: 'Artículos elegibles' },
          { name: 'totalValue', type: 'number', description: 'Valor acumulado' },
          { name: 'payloadBytes', type: 'number', description: 'Tamaño serializado' },
        ],
        sampleInput: { items: largeItems, minStock: 5 },
        testCases: [
          { name: 'Filtrado estándar', kind: 'standard', input: { items: [{ sku: 'S1', qty: 10, price: 2.5 }, { sku: 'S2', qty: 2, price: 9.0 }], minStock: 5 } },
          { name: 'Sin elegibles', kind: 'edge', input: { items: [{ sku: 'S1', qty: 1, price: 5.0 }], minStock: 10 } },
          { name: 'Lista vacía', kind: 'fuzz', input: { items: [], minStock: 0 } },
        ],
      },
    },
  ];

  for (const m of modulesData) {
    const v1Id = `ver_${m.id}_v1_py`;
    db.prepare(`
      INSERT INTO modules (
        id, project_id, name, file_path, entry_function, description, workload_kind,
        primary_language, active_version_id, canary_version_id, canary_percent, source_hash,
        compatibility_state, shared_state_key, depends_on, contract_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      m.id,
      projectId,
      m.name,
      m.filePath,
      m.entryFunction,
      m.description,
      m.workloadKind,
      'python',
      v1Id,
      null,
      0,
      sha256(m.sourceCode),
      'synced',
      m.sharedStateKey,
      JSON.stringify(m.dependsOn),
      JSON.stringify(m.contract),
    );

    db.prepare(`
      INSERT INTO module_versions (
        id, module_id, label, language, strategy, source_code, artifact_path,
        status, traffic_percent, created_at, notes, ai_assisted
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      v1Id,
      m.id,
      'v1-python (Original)',
      'python',
      'original',
      m.sourceCode,
      path.join(pySrcDir, path.basename(m.filePath)),
      'active',
      100,
      now,
      'Implementación original en Python conservada intacta para respaldo y rollback.',
      0,
    );
  }

  const depFindings: Array<Omit<DependencyFinding, 'id' | 'projectId'>> = [
    {
      manifestFile: 'requirements.txt',
      packageName: 'json (stdlib) / jsonschema==4.17.3',
      currentVersion: 'stdlib / 4.17.3',
      ecosystem: 'python',
      severity: 'performance',
      issue: 'Serialización JSON intensiva en Python puro y validación lenta en lotes grandes.',
      recommendedAlternative: 'orjson + pydantic-core / fastjsonschema',
      estimatedGain: '3× a 6× menos tiempo de serialización sin cambiar de lenguaje',
      applied: false,
    },
    {
      manifestFile: 'requirements.txt',
      packageName: 'requests==2.28.1',
      currentVersion: '2.28.1',
      ecosystem: 'python',
      severity: 'both',
      issue: 'Versión antigua con bloqueo síncrono y advertencias conocidas de seguridad en redirecciones (CVE-2023-32681).',
      recommendedAlternative: 'httpx >= 0.27 (con pool HTTP/2) o requests >= 2.32.3',
      estimatedGain: 'Reutilización de conexiones + cierre de vulnerabilidad TLS/headers',
      applied: false,
    },
  ];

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
      dep.applied ? 1 : 0,
    );
  }

  addAuditLog({
    projectId,
    moduleId: null,
    actor: 'NOVA CORE',
    action: 'project_created',
    summary: 'Proyecto de referencia PyCommerce Engine inicializado con código Python y assets web reales',
    details: '3 módulos ejecutables registrados bajo NOVA Bridge con manifiesto requirements.txt y frontend HTML/CSS/JS.',
    canRollback: false,
  });

  addSecurityEvent({
    severity: 'info',
    category: 'sandbox',
    message: 'Entorno NOVA Shield inicializado: variables de secreto excluidas de subprocesos Python/C++/Node.',
    target: projectId,
  });
}

export function getAllProjects(ownerId?: string): ProjectRecord[] {
  const rows = ownerId
    ? db.prepare('SELECT * FROM projects WHERE owner_id = ? ORDER BY updated_at DESC').all(ownerId)
    : db.prepare('SELECT * FROM projects ORDER BY updated_at DESC').all();
  return rows.map((row) => hydrateProject(row));
}

export function getProjectById(projectId: string): ProjectRecord | null {
  const row = db.prepare('SELECT * FROM projects WHERE id = ?').get(projectId);
  if (!row) return null;
  return hydrateProject(row);
}

export function getProjectByIdForOwner(projectId: string, ownerId: string): ProjectRecord | null {
  const row = db
    .prepare('SELECT * FROM projects WHERE id = ? AND owner_id = ?')
    .get(projectId, ownerId);
  if (!row) return null;
  return hydrateProject(row);
}

export function getProjectOwnerId(projectId: string): string | null {
  const row = db.prepare('SELECT owner_id FROM projects WHERE id = ?').get(projectId);
  return row?.owner_id ? String(row.owner_id) : null;
}

function hydrateProject(row: Record<string, unknown>): ProjectRecord {
  const projectId = String(row.id);
  const modRows = db.prepare('SELECT * FROM modules WHERE project_id = ? ORDER BY name ASC').all(projectId);
  const modules: ModuleRecord[] = modRows.map((m) => {
    const modId = String(m.id);
    const verRows = db.prepare('SELECT * FROM module_versions WHERE module_id = ? ORDER BY created_at ASC').all(modId);
    const versions: ModuleVersion[] = verRows.map((v) => ({
      id: String(v.id),
      moduleId: String(v.module_id),
      label: String(v.label),
      language: String(v.language) as ModuleVersion['language'],
      strategy: String(v.strategy) as ModuleVersion['strategy'],
      sourceCode: String(v.source_code),
      artifactPath: v.artifact_path ? String(v.artifact_path) : null,
      status: String(v.status) as ModuleVersion['status'],
      trafficPercent: Number(v.traffic_percent),
      createdAt: String(v.created_at),
      notes: String(v.notes),
      aiAssisted: Number(v.ai_assisted) === 1,
    }));

    return {
      id: modId,
      projectId: String(m.project_id),
      name: String(m.name),
      filePath: String(m.file_path),
      entryFunction: String(m.entry_function),
      description: String(m.description),
      workloadKind: String(m.workload_kind) as ModuleRecord['workloadKind'],
      primaryLanguage: String(m.primary_language) as ModuleRecord['primaryLanguage'],
      activeVersionId: String(m.active_version_id),
      canaryVersionId: m.canary_version_id ? String(m.canary_version_id) : null,
      canaryPercent: Number(m.canary_percent),
      sourceHash: String(m.source_hash),
      compatibilityState: String(m.compatibility_state) as ModuleRecord['compatibilityState'],
      sharedStateKey: String(m.shared_state_key),
      dependsOn: JSON.parse(String(m.depends_on)) as string[],
      contract: JSON.parse(String(m.contract_json)) as ModuleRecord['contract'],
      versions,
      lastAvgMs: m.last_avg_ms !== null && m.last_avg_ms !== undefined ? Number(m.last_avg_ms) : null,
      lastP95Ms: m.last_p95_ms !== null && m.last_p95_ms !== undefined ? Number(m.last_p95_ms) : null,
      lastMemoryKb: m.last_memory_kb !== null && m.last_memory_kb !== undefined ? Number(m.last_memory_kb) : null,
      callCount: Number(m.call_count ?? 0),
    };
  });

  const depRows = db.prepare('SELECT * FROM dependency_findings WHERE project_id = ?').all(projectId);
  const dependencies: DependencyFinding[] = depRows.map((d) => ({
    id: String(d.id),
    projectId: String(d.project_id),
    manifestFile: String(d.manifest_file),
    packageName: String(d.package_name),
    currentVersion: String(d.current_version),
    ecosystem: String(d.ecosystem) as DependencyFinding['ecosystem'],
    severity: String(d.severity) as DependencyFinding['severity'],
    issue: String(d.issue),
    recommendedAlternative: String(d.recommended_alternative),
    estimatedGain: String(d.estimated_gain),
    applied: Number(d.applied) === 1,
    installStatus: d.install_status ? String(d.install_status) : null,
  }));

  const propRows = db.prepare('SELECT * FROM proposals WHERE project_id = ? ORDER BY created_at DESC').all(projectId);
  const proposals: OptimizationProposal[] = propRows.map((p) => ({
    id: String(p.id),
    projectId: String(p.project_id),
    moduleId: String(p.module_id),
    moduleName: String(p.module_name),
    layer: String(p.layer) as OptimizationProposal['layer'],
    title: String(p.title),
    detectedIssue: String(p.detected_issue),
    rootCause: String(p.root_cause),
    recommendedTarget: String(p.recommended_target),
    languageScores: JSON.parse(String(p.language_scores)),
    conflictGroup: String(p.conflict_group),
    dependsOnModuleIds: JSON.parse(String(p.depends_on_module_ids)),
    expectedImprovement: String(p.expected_improvement),
    risks: JSON.parse(String(p.risks)),
    preserveContract: String(p.preserve_contract),
    candidateVersionId: p.candidate_version_id ? String(p.candidate_version_id) : null,
    status: String(p.status) as OptimizationProposal['status'],
    validationPassed: p.validation_passed !== null && p.validation_passed !== undefined ? Number(p.validation_passed) === 1 : null,
    validationSummary: p.validation_summary ? String(p.validation_summary) : null,
    validationCases: JSON.parse(String(p.validation_cases)),
    baselineMetrics: p.baseline_metrics ? JSON.parse(String(p.baseline_metrics)) : null,
    candidateMetrics: p.candidate_metrics ? JSON.parse(String(p.candidate_metrics)) : null,
    createdAt: String(p.created_at),
  }));

  return {
    id: projectId,
    name: String(row.name),
    description: String(row.description),
    origin: String(row.origin) as ProjectRecord['origin'],
    workspacePath: String(row.workspace_path),
    primaryLanguage: String(row.primary_language) as ProjectRecord['primaryLanguage'],
    detectedLanguages: JSON.parse(String(row.detected_languages)),
    manifests: JSON.parse(String(row.manifests)),
    governanceMode: String(row.governance_mode) as ProjectRecord['governanceMode'],
    latencyThresholdMs: Number(row.latency_threshold_ms),
    minImprovementPercent: Number(row.min_improvement_percent),
    turboState: JSON.parse(String(row.turbo_state)) as TurboLayerState,
    languageWeights: row.language_weights
      ? { ...defaultLanguageWeights(), ...JSON.parse(String(row.language_weights)) }
      : defaultLanguageWeights(),
    webReport: row.web_report ? (JSON.parse(String(row.web_report)) as WebOptimizationReport) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    modules,
    dependencies,
    proposals,
  };
}

export function getProfilerSamples(projectId: string, limit = 120): ProfilerSample[] {
  const rows = db
    .prepare('SELECT * FROM profiler_samples WHERE project_id = ? ORDER BY created_at DESC LIMIT ?')
    .all(projectId, limit);
  return rows.map((r) => ({
    id: String(r.id),
    projectId: String(r.project_id),
    moduleId: String(r.module_id),
    versionId: String(r.version_id),
    language: String(r.language) as ProfilerSample['language'],
    endpoint: String(r.endpoint),
    causeCategory: String(r.cause_category) as ProfilerSample['causeCategory'],
    totalMs: Number(r.total_ms),
    computeMs: Number(r.compute_ms),
    bridgeMs: Number(r.bridge_ms),
    memoryKb: Number(r.memory_kb),
    payloadBytes: Number(r.payload_bytes),
    statusCode: Number(r.status_code),
    cacheStatus: String(r.cache_status) as ProfilerSample['cacheStatus'],
    compressionRatio: Number(r.compression_ratio),
    protocol: String(r.protocol),
    createdAt: String(r.created_at),
  }));
}

export function getAuditLogs(projectId: string, limit = 100): AuditEntry[] {
  const rows = db
    .prepare('SELECT * FROM audit_logs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?')
    .all(projectId, limit);
  return rows.map((r) => ({
    id: String(r.id),
    projectId: String(r.project_id),
    moduleId: r.module_id ? String(r.module_id) : null,
    actor: String(r.actor),
    action: String(r.action) as AuditEntry['action'],
    summary: String(r.summary),
    details: String(r.details),
    canRollback: Number(r.can_rollback) === 1,
    rollbackTargetVersionId: r.rollback_target_version_id ? String(r.rollback_target_version_id) : null,
    createdAt: String(r.created_at),
  }));
}

export function getSecurityEvents(limit = 40, ownerId?: string): SecurityEvent[] {
  const rows = ownerId
    ? db
        .prepare('SELECT * FROM security_events WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?')
        .all(ownerId, limit)
    : db.prepare('SELECT * FROM security_events ORDER BY created_at DESC LIMIT ?').all(limit);
  return rows.map((r) => ({
    id: String(r.id),
    severity: String(r.severity) as SecurityEvent['severity'],
    category: String(r.category) as SecurityEvent['category'],
    message: String(r.message),
    target: String(r.target),
    createdAt: String(r.created_at),
  }));
}
