import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  appendChainedAudit,
  DEFAULT_OWNER_ID,
  db,
  getSecurityEvents,
  NOVA_DATA_DIR,
  verifyAuditChain,
} from './db.ts';
import { listProviderConnections } from './oauth.ts';
import { sweepExpiredAuditTemps } from './siteAuditor.ts';
import { getVaultStatus } from './vault.ts';

export const BACKUPS_DIR = path.join(NOVA_DATA_DIR, 'backups');
fs.mkdirSync(BACKUPS_DIR, { recursive: true });

// ---------------------------------------------------------------------------
// 1. NOVA Benchmark (Strictly Measured Real Samples)
// ---------------------------------------------------------------------------

export function computePercentiles(samples: number[]): { p50: number; p95: number; p99: number } {
  if (samples.length === 0) return { p50: 0, p95: 0, p99: 0 };
  const sorted = [...samples].sort((a, b) => a - b);
  const pick = (p: number) => {
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
    return Number(sorted[idx].toFixed(2));
  };
  return { p50: pick(50), p95: pick(95), p99: pick(99) };
}

export function recordMeasuredBenchmarkRun(input: {
  ownerId?: string;
  projectId?: string | null;
  label: string;
  phase: 'before' | 'after' | 'snapshot';
  protocol: string;
  encoding: string;
  rawBytes: number;
  wireBytes: number;
  latenciesMs: number[];
  notes?: string;
}) {
  const ownerId = input.ownerId || DEFAULT_OWNER_ID;
  const pct = computePercentiles(input.latenciesMs);
  const id = `bmk_${crypto.randomUUID().slice(0, 10)}`;
  const nowIso = new Date().toISOString();
  const envLabel = `Node ${process.version} · ${os.platform()}/${os.arch()}`;

  db.prepare(`
    INSERT INTO benchmark_runs (
      id, owner_id, project_id, label, phase, environment, protocol, encoding,
      raw_bytes, wire_bytes, p50_ms, p95_ms, p99_ms, samples_count, data_kind, notes, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'measured', ?, ?)
  `).run(
    id,
    ownerId,
    input.projectId ?? null,
    input.label,
    input.phase,
    envLabel,
    input.protocol,
    input.encoding,
    Math.max(0, Math.round(input.rawBytes)),
    Math.max(0, Math.round(input.wireBytes)),
    pct.p50,
    pct.p95,
    pct.p99,
    input.latenciesMs.length,
    input.notes ?? null,
    nowIso,
  );

  return {
    id,
    label: input.label,
    phase: input.phase,
    environment: envLabel,
    protocol: input.protocol,
    encoding: input.encoding,
    rawBytes: Math.round(input.rawBytes),
    wireBytes: Math.round(input.wireBytes),
    ...pct,
    samplesCount: input.latenciesMs.length,
    dataKind: 'measured' as const,
    notes: input.notes ?? null,
    createdAt: nowIso,
  };
}

export function listBenchmarkRuns(ownerId = DEFAULT_OWNER_ID, limit = 40) {
  const rows = db
    .prepare('SELECT * FROM benchmark_runs WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?')
    .all(ownerId, limit);
  return rows.map((r) => ({
    id: String(r.id),
    projectId: r.project_id ? String(r.project_id) : null,
    label: String(r.label),
    phase: String(r.phase),
    environment: String(r.environment),
    protocol: String(r.protocol),
    encoding: String(r.encoding),
    rawBytes: Number(r.raw_bytes),
    wireBytes: Number(r.wire_bytes),
    p50Ms: Number(r.p50_ms),
    p95Ms: Number(r.p95_ms),
    p99Ms: Number(r.p99_ms),
    samplesCount: Number(r.samples_count),
    dataKind: String(r.data_kind) as 'measured' | 'estimate',
    notes: r.notes ? String(r.notes) : null,
    createdAt: String(r.created_at),
  }));
}

// ---------------------------------------------------------------------------
// 2. NOVA Security Monitor (Unified Real Signals + Secret Scanner)
// ---------------------------------------------------------------------------

export const SECRET_PATTERNS: Array<{
  id: string;
  label: string;
  regex: RegExp;
  limitation: string;
}> = [
  {
    id: 'github_pat',
    label: 'Posible token personal u OAuth de GitHub',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
    limitation: 'Detecta prefijos estándar de GitHub; no detecta tokens truncados o codificados en base64.',
  },
  {
    id: 'aws_access_key',
    label: 'Posible clave AWS Access Key ID',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    limitation: 'Solo identifica el ID público (AKIA/ASIA); una clave secreta AWS arbitraria de 40 caracteres sin contexto requiere revisión humana.',
  },
  {
    id: 'google_api_key',
    label: 'Posible clave API de Google',
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
    limitation: 'Algunas claves de navegador son públicas por diseño si tienen restricción de dominio HTTP referrer.',
  },
  {
    id: 'stripe_key',
    label: 'Posible clave secreta o restringida de Stripe',
    regex: /\b(?:sk_live|sk_test|rk_live|rk_test)_[0-9A-Za-z]{20,}\b/g,
    limitation: 'Las claves de prueba (test) pueden generar alertas informativas; verifica si corresponden a sandbox.',
  },
  {
    id: 'slack_token',
    label: 'Posible token de Slack',
    regex: /\bxox[baprs]-[0-9A-Za-z\-]{10,}\b/g,
    limitation: 'Basado en prefijos históricos de Slack; no valida si el token sigue activo.',
  },
  {
    id: 'openai_anthropic_key',
    label: 'Posible clave API tipo sk- (LLM/SaaS)',
    regex: /\bsk-(?:ant-)?[A-Za-z0-9_\-]{24,}\b/g,
    limitation: 'Puede producir falsos positivos con identificadores sintéticos que empiecen por sk-.',
  },
  {
    id: 'private_key',
    label: 'Bloque de clave privada PEM',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g,
    limitation: 'Detecta cabeceras PEM estándar; no inspecciona formatos binarios DER o PFX.',
  },
  {
    id: 'jwt_token',
    label: 'Posible JWT incrustado',
    regex: /\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g,
    limitation: 'Identifica JWT por estructura base64url; no distingue si está expirado o es un ejemplo de pruebas.',
  },
  {
    id: 'generic_secret_assignment',
    label: 'Asignación literal a password/secret/api_key',
    regex: /\b(?:password|passwd|client_secret|api_secret|secret_key)\s*[:=]\s*["'][^"'\s]{10,}["']/gi,
    limitation: 'Heurística básica: puede marcar placeholders largos o valores de ejemplo y no detecta nombres de variable no estándar.',
  },
];

export function scanTextForSecrets(text: string): Array<{
  id: string;
  label: string;
  count: number;
  limitation: string;
}> {
  const findings: Array<{ id: string; label: string; count: number; limitation: string }> = [];
  for (const pat of SECRET_PATTERNS) {
    const matches = text.match(pat.regex);
    if (matches && matches.length > 0) {
      findings.push({ id: pat.id, label: pat.label, count: matches.length, limitation: pat.limitation });
    }
  }
  return findings;
}

export function buildSecurityMonitorSnapshot(ownerId = DEFAULT_OWNER_ID) {
  const chain = verifyAuditChain();
  const vault = getVaultStatus();
  const connections = listProviderConnections(ownerId);
  const events = getSecurityEvents(25, ownerId);

  const alerts: Array<{ severity: 'high' | 'medium' | 'info'; area: string; title: string; action: string }> = [];
  if (!chain.valid) {
    alerts.push({
      severity: 'high',
      area: 'audit_chain',
      title: `Cadena hash SHA-256 con alteración detectada en seq=${chain.brokenAtSeq}`,
      action: 'Revisa los registros de auditoría y restaura desde un backup verificado.',
    });
  }
  if (!vault.persistentEncryptionReady) {
    alerts.push({
      severity: 'medium',
      area: 'encryption_vault',
      title: 'Bóveda en modo memoria efímera (sin NOVA_ENCRYPTION_KEY)',
      action: 'Configura NOVA_ENCRYPTION_KEY (16+ chars) para cifrar tokens persistidos con AES-256-GCM.',
    });
  }
  for (const conn of connections) {
    if (conn.scopes.includes('repo') && conn.scopes.includes('workflow')) {
      alerts.push({
        severity: 'info',
        area: 'oauth_scopes',
        title: `Conexión ${conn.accountLogin} tiene permisos elevados (repo + workflow)`,
        action: 'Revoca la conexión cuando termines de instalar si solo usas Actions autónomos.',
      });
    }
  }

  return {
    auditChain: chain,
    auditChainGuaranteeNote:
      'La cadena audit_chain ofrece detección de alteraciones (tamper-evident) dentro de SQLite, NO inmutabilidad física: alguien con escritura total en disco/DB podría recalcular toda la cadena si no exportas checkpoints externos.',
    secretScannerLimitations: SECRET_PATTERNS.map((p) => ({ id: p.id, label: p.label, limitation: p.limitation })),
    vaultStatus: vault,
    connectionsCount: connections.filter((c) => c.status === 'active').length,
    recentEvents: events,
    alerts,
    checkedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// 3. System Backups + Automated Isolated Recovery Verification
// ---------------------------------------------------------------------------

function sha256File(filePath: string): string {
  const data = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function createSystemBackup(label = 'Respaldo manual NOVA', ownerId = DEFAULT_OWNER_ID) {
  const id = `bkp_${crypto.randomUUID().slice(0, 10)}`;
  const destPath = path.join(BACKUPS_DIR, `${id}.db`);
  // SQLite atomic snapshot using VACUUM INTO
  const safeDest = destPath.replace(/'/g, "''");
  db.exec(`VACUUM INTO '${safeDest}'`);

  const stat = fs.statSync(destPath);
  const checksum = sha256File(destPath);
  const rowCounts = {
    projects: Number(db.prepare('SELECT COUNT(*) AS c FROM projects').get()?.c ?? 0),
    audit_chain: Number(db.prepare('SELECT COUNT(*) AS c FROM audit_chain').get()?.c ?? 0),
    managed_installations: Number(db.prepare('SELECT COUNT(*) AS c FROM managed_installations').get()?.c ?? 0),
    benchmark_runs: Number(db.prepare('SELECT COUNT(*) AS c FROM benchmark_runs').get()?.c ?? 0),
  };

  const nowIso = new Date().toISOString();
  db.prepare(`
    INSERT INTO system_backups (
      id, owner_id, label, file_path, sha256_checksum, size_bytes, row_counts_json,
      recovery_verified, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
  `).run(id, ownerId, label, destPath, checksum, stat.size, JSON.stringify(rowCounts), nowIso);

  appendChainedAudit({
    ownerId,
    actor: ownerId,
    action: 'backup_created',
    summary: `Respaldo SQLite creado (${stat.size} bytes, SHA-256 ${checksum.slice(0, 12)}...).`,
    details: { backupId: id, checksum, rowCounts },
  });

  return { id, label, filePath: destPath, sha256Checksum: checksum, sizeBytes: stat.size, rowCounts, createdAt: nowIso };
}

export function verifyBackupRecovery(backupId: string, ownerId = DEFAULT_OWNER_ID): {
  ok: boolean;
  integrityCheck: string;
  checksumMatch: boolean;
  chainValid: boolean;
  restoredRowCounts: Record<string, number>;
  details: string;
} {
  const row = db
    .prepare('SELECT * FROM system_backups WHERE id = ? AND owner_id = ?')
    .get(backupId, ownerId);
  if (!row) throw new Error('Backup no encontrado.');
  const filePath = path.resolve(String(row.file_path));
  if (!filePath.startsWith(BACKUPS_DIR + path.sep)) {
    throw new Error('Ruta de backup fuera del directorio permitido.');
  }
  if (!fs.existsSync(filePath)) throw new Error('Archivo de backup inexistente en disco.');

  const currentChecksum = sha256File(filePath);
  const checksumMatch = currentChecksum === String(row.sha256_checksum);

  const tmpCopy = path.join(BACKUPS_DIR, `verify_${crypto.randomUUID().slice(0, 8)}.db`);
  fs.copyFileSync(filePath, tmpCopy);

  let integrityCheck = 'unknown';
  let chainValid = false;
  let restoredRowCounts: Record<string, number> = {};

  try {
    const tmpDb = new DatabaseSync(tmpCopy);
    try {
      const res = tmpDb.prepare('PRAGMA integrity_check').get();
      integrityCheck = res ? String(res.integrity_check) : 'failed';

      restoredRowCounts = {
        projects: Number(tmpDb.prepare('SELECT COUNT(*) AS c FROM projects').get()?.c ?? 0),
        audit_chain: Number(tmpDb.prepare('SELECT COUNT(*) AS c FROM audit_chain').get()?.c ?? 0),
        managed_installations: Number(tmpDb.prepare('SELECT COUNT(*) AS c FROM managed_installations').get()?.c ?? 0),
        benchmark_runs: Number(tmpDb.prepare('SELECT COUNT(*) AS c FROM benchmark_runs').get()?.c ?? 0),
      };

      // Independently verify hash chain inside the restored backup copy
      const chainRows = tmpDb.prepare('SELECT * FROM audit_chain ORDER BY seq ASC').all();
      let prev = 'GENESIS_00000000000000000000000000000000';
      chainValid = true;
      for (const cr of chainRows) {
        if (String(cr.prev_hash) !== prev) {
          chainValid = false;
          break;
        }
        const canonical = JSON.stringify([
          String(cr.prev_hash),
          String(cr.created_at),
          String(cr.owner_id),
          cr.project_id ? String(cr.project_id) : null,
          String(cr.actor),
          String(cr.action),
          String(cr.summary),
          String(cr.details_json),
        ]);
        const expected = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
        if (expected !== String(cr.entry_hash)) {
          chainValid = false;
          break;
        }
        prev = expected;
      }
    } finally {
      tmpDb.close();
    }
  } finally {
    if (fs.existsSync(tmpCopy)) fs.rmSync(tmpCopy, { force: true });
  }

  const ok = checksumMatch && integrityCheck === 'ok' && chainValid;
  const details = ok
    ? `Recuperación verificada: checksum intacto, integrity_check=ok, cadena SHA-256 válida (${restoredRowCounts.audit_chain} entradas).`
    : `Fallo de verificación: checksum=${checksumMatch}, integrity=${integrityCheck}, chain=${chainValid}.`;

  db.prepare(`
    UPDATE system_backups
    SET recovery_verified = ?, recovery_verified_at = ?, recovery_details = ?
    WHERE id = ? AND owner_id = ?
  `).run(ok ? 1 : 0, new Date().toISOString(), details, backupId, ownerId);

  return { ok, integrityCheck, checksumMatch, chainValid, restoredRowCounts, details };
}

export function listSystemBackups(ownerId = DEFAULT_OWNER_ID) {
  const rows = db
    .prepare('SELECT * FROM system_backups WHERE owner_id = ? ORDER BY created_at DESC')
    .all(ownerId);
  return rows.map((r) => ({
    id: String(r.id),
    label: String(r.label),
    sha256Checksum: String(r.sha256_checksum),
    sizeBytes: Number(r.size_bytes),
    rowCounts: JSON.parse(String(r.row_counts_json || '{}')) as Record<string, number>,
    recoveryVerified: Number(r.recovery_verified) === 1,
    recoveryVerifiedAt: r.recovery_verified_at ? String(r.recovery_verified_at) : null,
    recoveryDetails: r.recovery_details ? String(r.recovery_details) : null,
    createdAt: String(r.created_at),
  }));
}

// ---------------------------------------------------------------------------
// 4. NOVA Automation (Non-overlapping Local Scheduler + Task Registry)
// ---------------------------------------------------------------------------

const runningTaskIds = new Set<string>();

export function ensureDefaultAutomationTasks(ownerId = DEFAULT_OWNER_ID) {
  const cnt = Number(
    db.prepare('SELECT COUNT(*) AS c FROM automation_tasks WHERE owner_id = ?').get(ownerId)?.c ?? 0,
  );
  if (cnt > 0) return;
  const nowIso = new Date().toISOString();
  const ins = db.prepare(`
    INSERT INTO automation_tasks (
      id, owner_id, name, task_kind, execution_target, interval_ms, cron_expr,
      enabled, config_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, '{}', ?)
  `);
  ins.run(
    `task_cleanup_${ownerId}`,
    ownerId,
    'Limpieza automática de archivos temporales TTL',
    'temp_cleanup',
    'local_server',
    15 * 60 * 1000,
    '*/15 * * * *',
    nowIso,
  );
  ins.run(
    `task_integrity_${ownerId}`,
    ownerId,
    'Verificación de integridad SHA-256 de auditoría',
    'audit_integrity',
    'local_server',
    60 * 60 * 1000,
    '0 * * * *',
    nowIso,
  );
  ins.run(
    `task_backup_verify_${ownerId}`,
    ownerId,
    'Comprobación periódica de recuperación de backups',
    'backup_verify',
    'local_server',
    24 * 60 * 60 * 1000,
    '0 4 * * *',
    nowIso,
  );
}

export async function executeAutomationTask(taskId: string, ownerId = DEFAULT_OWNER_ID): Promise<{
  ok: boolean;
  skippedOverlap: boolean;
  status: string;
  message: string;
}> {
  if (runningTaskIds.has(taskId)) {
    return {
      ok: true,
      skippedOverlap: true,
      status: 'skipped_overlap',
      message: 'Ejecución omitida porque la tarea anterior sigue en curso (guard anti-solapamiento).',
    };
  }
  const task = db
    .prepare('SELECT * FROM automation_tasks WHERE id = ? AND owner_id = ?')
    .get(taskId, ownerId);
  if (!task) throw new Error('Tarea programada no encontrada.');

  runningTaskIds.add(taskId);
  const nowIso = new Date().toISOString();
  try {
    let message = '';
    const kind = String(task.task_kind);
    if (kind === 'temp_cleanup') {
      const removed = sweepExpiredAuditTemps();
      message = `Limpieza completada: ${removed} artefacto(s) expirado(s) eliminados.`;
    } else if (kind === 'audit_integrity') {
      const ver = verifyAuditChain();
      message = ver.valid
        ? `Integridad verificada (${ver.totalEntries} registros SHA-256 intactos).`
        : `ALERTA de integridad: ${ver.reason}`;
      if (!ver.valid) throw new Error(message);
    } else if (kind === 'backup_verify') {
      const latest = db
        .prepare('SELECT id FROM system_backups WHERE owner_id = ? ORDER BY created_at DESC LIMIT 1')
        .get(ownerId);
      if (latest) {
        const res = verifyBackupRecovery(String(latest.id), ownerId);
        message = res.details;
        if (!res.ok) throw new Error(message);
      } else {
        const created = createSystemBackup('Respaldo automático programado', ownerId);
        const res = verifyBackupRecovery(created.id, ownerId);
        message = `Backup inicial creado y verificado: ${res.details}`;
      }
    } else {
      message = 'Tarea de recordatorio registrada (sin efecto secundario).';
    }

    db.prepare(`
      UPDATE automation_tasks SET last_run_at = ?, last_status = 'ok', last_message = ? WHERE id = ? AND owner_id = ?
    `).run(nowIso, message, taskId, ownerId);
    return { ok: true, skippedOverlap: false, status: 'ok', message };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    db.prepare(`
      UPDATE automation_tasks SET last_run_at = ?, last_status = 'failed', last_message = ? WHERE id = ? AND owner_id = ?
    `).run(nowIso, msg, taskId, ownerId);
    return { ok: false, skippedOverlap: false, status: 'failed', message: msg };
  } finally {
    runningTaskIds.delete(taskId);
  }
}

export function listAutomationTasks(ownerId = DEFAULT_OWNER_ID) {
  ensureDefaultAutomationTasks(ownerId);
  const rows = db
    .prepare('SELECT * FROM automation_tasks WHERE owner_id = ? ORDER BY created_at ASC')
    .all(ownerId);
  return rows.map((r) => ({
    id: String(r.id),
    name: String(r.name),
    taskKind: String(r.task_kind),
    executionTarget: String(r.execution_target),
    intervalMs: r.interval_ms !== null ? Number(r.interval_ms) : null,
    cronExpr: r.cron_expr ? String(r.cron_expr) : null,
    enabled: Number(r.enabled) === 1,
    lastRunAt: r.last_run_at ? String(r.last_run_at) : null,
    lastStatus: r.last_status ? String(r.last_status) : null,
    lastMessage: r.last_message ? String(r.last_message) : null,
    createdAt: String(r.created_at),
  }));
}

export function toggleAutomationTask(taskId: string, enabled: boolean, ownerId = DEFAULT_OWNER_ID) {
  db.prepare('UPDATE automation_tasks SET enabled = ? WHERE id = ? AND owner_id = ?').run(
    enabled ? 1 : 0,
    taskId,
    ownerId,
  );
  return listAutomationTasks(ownerId);
}
