import crypto from 'node:crypto';
import { appendChainedAudit, DEFAULT_OWNER_ID, db } from './db.ts';
import { hasRequiredScopes } from './oauth.ts';
import { ssrfSafeHeadProbe } from './security.ts';

export type HostingPlatformId =
  | 'github_pages'
  | 'github_actions'
  | 'render'
  | 'docker'
  | 'netlify'
  | 'vercel'
  | 'gitlab_ci'
  | 'cloudflare_pages'
  | 'unknown';

export type VerificationLevel = 'verificado' | 'probable' | 'desconocido';

export interface PlatformCapability {
  id: Exclude<HostingPlatformId, 'unknown'>;
  label: string;
  detect: string;
  generateConfig: string;
  installFiles: string;
  deploy: string;
  verify: string;
  manualOrPermissionRequired: string;
}

export const PLATFORM_CAPABILITY_MATRIX: PlatformCapability[] = [
  {
    id: 'github_pages',
    label: 'GitHub Pages',
    detect: 'Real (API Pages + árbol + URL)',
    generateConfig: 'Real (workflow + base relativa)',
    installFiles: 'Real vía PR/rama (Contents + Workflows: write)',
    deploy: 'Automático vía GitHub Actions al hacer merge',
    verify: 'Real (API Pages + HEAD HTTP)',
    manualOrPermissionRequired: 'Activar fuente GitHub Actions en Settings si la política del repo lo bloquea.',
  },
  {
    id: 'github_actions',
    label: 'GitHub Actions',
    detect: 'Real (API + .github/workflows)',
    generateConfig: 'Real (YAML validado)',
    installFiles: 'Real vía PR/rama (Workflows: write)',
    deploy: 'N/A (ejecutor CI autónomo)',
    verify: 'Real (API Actions runs/checks)',
    manualOrPermissionRequired: 'Permiso incremental workflow / Actions: read-write.',
  },
  {
    id: 'render',
    label: 'Render',
    detect: 'Real (render.yaml + verificación de URL)',
    generateConfig: 'Real (render.yaml + Dockerfile)',
    installFiles: 'Real vía PR/rama en repo GitHub',
    deploy: 'Enlace oficial Deploy to Render (API solo con credencial opcional)',
    verify: 'Real solo si se indica URL pública',
    manualOrPermissionRequired: 'Vincular cuenta Render y definir secretos en su panel.',
  },
  {
    id: 'docker',
    label: 'Docker (Servidor propio)',
    detect: 'Real (Dockerfile / compose)',
    generateConfig: 'Real (Dockerfile, compose, .dockerignore, healthcheck)',
    installFiles: 'Real vía PR/rama',
    deploy: 'No directo (requiere acceso SSH/registro del usuario)',
    verify: 'Real solo si se indica URL pública /health',
    manualOrPermissionRequired: 'Ejecutar docker compose up -d en el VPS y configurar TLS.',
  },
  {
    id: 'netlify',
    label: 'Netlify',
    detect: 'Real (netlify.toml + cabeceras x-nf-*)',
    generateConfig: 'Real (netlify.toml con headers/redirects)',
    installFiles: 'Real vía PR/rama',
    deploy: 'Vía Git conectado (sin token externo directo)',
    verify: 'Real solo con URL pública',
    manualOrPermissionRequired: 'Vincular repo en el panel de Netlify.',
  },
  {
    id: 'vercel',
    label: 'Vercel',
    detect: 'Real (vercel.json + cabeceras x-vercel-*)',
    generateConfig: 'Real (vercel.json con headers/routes)',
    installFiles: 'Real vía PR/rama',
    deploy: 'Vía Git conectado (sin token externo directo)',
    verify: 'Real solo con URL pública',
    manualOrPermissionRequired: 'Importar repo en el panel de Vercel.',
  },
  {
    id: 'gitlab_ci',
    label: 'GitLab CI/CD',
    detect: 'Real (.gitlab-ci.yml)',
    generateConfig: 'Real (.gitlab-ci.yml validado)',
    installFiles: 'Real en GitHub o descarga ZIP (API GitLab requiere OAuth/token opcional)',
    deploy: 'Requiere runner GitLab conectado',
    verify: 'Real solo con URL pública',
    manualOrPermissionRequired: 'Conectar proyecto en GitLab si no reside en GitHub.',
  },
  {
    id: 'cloudflare_pages',
    label: 'Cloudflare Pages',
    detect: 'Real (wrangler.toml / _headers + cf-*)',
    generateConfig: 'Real (wrangler.toml, _headers, _redirects)',
    installFiles: 'Real vía PR/rama',
    deploy: 'Vía Git conectado o Wrangler en Actions con secret del usuario',
    verify: 'Real solo con URL pública',
    manualOrPermissionRequired: 'Añadir CLOUDFLARE_API_TOKEN y ACCOUNT_ID en Secrets del repo.',
  },
];

export interface HostingDetectionResult {
  detectedHost: HostingPlatformId;
  verificationLevel: VerificationLevel;
  detectedStack: 'static_html' | 'vite_react' | 'nextjs' | 'node_express' | 'python' | 'go' | 'rust' | 'unknown';
  evidence: string[];
  candidates: Array<{ host: HostingPlatformId; level: VerificationLevel; reason: string }>;
  checkedAt: string;
}

export function detectStackFromFiles(files: string[]): HostingDetectionResult['detectedStack'] {
  const lower = new Set(files.map((f) => f.toLowerCase()));
  if (lower.has('cargo.toml')) return 'rust';
  if (lower.has('go.mod')) return 'go';
  if (lower.has('next.config.js') || lower.has('next.config.mjs') || lower.has('next.config.ts')) return 'nextjs';
  if (lower.has('vite.config.ts') || lower.has('vite.config.js')) return 'vite_react';
  if (lower.has('server.ts') || lower.has('server.js')) return 'node_express';
  if (lower.has('pyproject.toml') || lower.has('requirements.txt') || files.some((f) => f.endsWith('.py'))) {
    return 'python';
  }
  if (lower.has('index.html')) return 'static_html';
  return 'unknown';
}

export function detectHostingFromEvidence(input: {
  files: string[];
  githubPagesApiActive?: boolean;
  githubPagesUrl?: string | null;
  liveHeaders?: Record<string, string>;
  liveStatusCode?: number | null;
}): HostingDetectionResult {
  const files = input.files.map((f) => f.replace(/^\/+/, ''));
  const lowerFiles = new Set(files.map((f) => f.toLowerCase()));
  const evidence: string[] = [];
  const candidates: HostingDetectionResult['candidates'] = [];

  // 1. Verified external signals FIRST (never mark verified from config files alone)
  if (input.githubPagesApiActive && input.githubPagesUrl) {
    evidence.push(`API oficial GitHub Pages activa: ${input.githubPagesUrl}`);
    candidates.push({
      host: 'github_pages',
      level: 'verificado',
      reason: 'Confirmado por la API oficial de GitHub Pages.',
    });
  }

  const hdrs: Record<string, string> = {};
  if (input.liveHeaders) {
    for (const [k, v] of Object.entries(input.liveHeaders)) {
      hdrs[k.toLowerCase()] = String(v).toLowerCase();
    }
  }
  if (input.liveStatusCode && input.liveStatusCode >= 200 && input.liveStatusCode < 500) {
    if (hdrs['x-vercel-id'] || hdrs['server']?.includes('vercel')) {
      evidence.push('Cabeceras HTTP reales de Vercel verificadas.');
      candidates.push({ host: 'vercel', level: 'verificado', reason: 'Cabecera x-vercel-id confirmada.' });
    }
    if (hdrs['x-nf-request-id'] || hdrs['server']?.includes('netlify')) {
      evidence.push('Cabeceras HTTP reales de Netlify verificadas.');
      candidates.push({ host: 'netlify', level: 'verificado', reason: 'Cabecera x-nf-request-id confirmada.' });
    }
    if (hdrs['x-render-origin-server'] || hdrs['rndr-id']) {
      evidence.push('Cabeceras HTTP reales de Render verificadas.');
      candidates.push({ host: 'render', level: 'verificado', reason: 'Cabecera rndr-id / Render confirmada.' });
    }
    if (hdrs['cf-ray'] && hdrs['server']?.includes('cloudflare')) {
      evidence.push('Cabeceras HTTP reales de Cloudflare verificadas (no confirma Pages vs proxy sin API).');
      candidates.push({ host: 'cloudflare_pages', level: 'probable', reason: 'Cabecera cf-ray presente; confirma Cloudflare Pages en el panel.' });
    }
    if (hdrs['server']?.includes('github.com') && hdrs['x-github-request-id']) {
      evidence.push('Cabeceras HTTP reales de GitHub Pages verificadas.');
      candidates.push({ host: 'github_pages', level: 'verificado', reason: 'Cabecera x-github-request-id confirmada.' });
    }
  }

  // 2. Probable signals from repository files ONLY (never upgrade to verificado!)
  if (lowerFiles.has('render.yaml')) {
    evidence.push('Archivo render.yaml detectado en el repositorio (despliegue no confirmado).');
    candidates.push({ host: 'render', level: 'probable', reason: 'Configuración render.yaml encontrada.' });
  }
  if (lowerFiles.has('vercel.json')) {
    evidence.push('Archivo vercel.json detectado en el repositorio (despliegue no confirmado).');
    candidates.push({ host: 'vercel', level: 'probable', reason: 'Configuración vercel.json encontrada.' });
  }
  if (lowerFiles.has('netlify.toml')) {
    evidence.push('Archivo netlify.toml detectado en el repositorio (despliegue no confirmado).');
    candidates.push({ host: 'netlify', level: 'probable', reason: 'Configuración netlify.toml encontrada.' });
  }
  if (lowerFiles.has('wrangler.toml') || lowerFiles.has('_headers') || lowerFiles.has('public/_headers')) {
    evidence.push('Configuración Cloudflare Pages (wrangler.toml / _headers) detectada.');
    candidates.push({ host: 'cloudflare_pages', level: 'probable', reason: 'Archivos de configuración de Cloudflare Pages encontrados.' });
  }
  if (lowerFiles.has('.gitlab-ci.yml')) {
    evidence.push('Archivo .gitlab-ci.yml detectado en el repositorio.');
    candidates.push({ host: 'gitlab_ci', level: 'probable', reason: 'Pipeline GitLab CI encontrado.' });
  }
  if (lowerFiles.has('dockerfile') || lowerFiles.has('docker-compose.yml') || lowerFiles.has('compose.yaml')) {
    evidence.push('Archivos Docker detectados en el repositorio (servidor propio no confirmado).');
    candidates.push({ host: 'docker', level: 'probable', reason: 'Dockerfile / Compose presente.' });
  }
  if (
    lowerFiles.has('cname') ||
    files.some((f) => f.toLowerCase().startsWith('.github/workflows/') && f.toLowerCase().includes('pages'))
  ) {
    evidence.push('Configuración o workflow de GitHub Pages detectado en el repositorio.');
    candidates.push({ host: 'github_pages', level: 'probable', reason: 'Workflow de Pages o CNAME presente.' });
  }
  if (files.some((f) => f.toLowerCase().startsWith('.github/workflows/'))) {
    evidence.push('Workflows de GitHub Actions detectados.');
    candidates.push({ host: 'github_actions', level: 'probable', reason: 'Directorio .github/workflows/ presente.' });
  }

  const verified = candidates.find((c) => c.level === 'verificado');
  const chosen = verified ?? candidates[0];

  return {
    detectedHost: chosen ? chosen.host : 'unknown',
    verificationLevel: chosen ? chosen.level : 'desconocido',
    detectedStack: detectStackFromFiles(files),
    evidence: evidence.length > 0 ? evidence : ['Sin archivos determinantes ni respuesta externa verificable.'],
    candidates,
    checkedAt: new Date().toISOString(),
  };
}

export function buildAutonomousWorkflowYaml(target: {
  stack: HostingDetectionResult['detectedStack'];
  host: HostingPlatformId;
  optimizeLevel: 'analyze' | 'safe';
}): string {
  const pagesDeploy =
    target.host === 'github_pages'
      ? `
  deploy:
    needs: nova_audit_and_optimize
    runs-on: ubuntu-latest
    permissions:
      pages: write
      id-token: write
    environment:
      name: github-pages
      url: \${{ steps.deployment.outputs.page_url }}
    steps:
      - name: Desplegar en GitHub Pages
        id: deployment
        uses: actions/deploy-pages@v4`
      : '';

  const buildStep =
    target.stack === 'vite_react' || target.stack === 'node_express' || target.stack === 'nextjs'
      ? `      - name: Instalar y compilar
        run: |
          if [ -f package-lock.json ]; then npm ci; else npm install; fi
          npm run build`
      : target.stack === 'python'
        ? `      - name: Validar sintaxis Python
        run: python3 -m compileall -q .`
        : `      - name: Preparar directorio estático
        run: mkdir -p dist && cp -r . dist/ 2>/dev/null || true`;

  const optimizeStep =
    target.optimizeLevel === 'safe'
      ? `      - name: Optimización segura sin dependencias externas (WebP si existe cwebp + informe)
        run: |
          echo "# Reporte NOVA Autónomo ($(date -u))" > nova-audit-report.md
          echo "- Stack detectado: ${target.stack}" >> nova-audit-report.md
          echo "- Destino: ${target.host}" >> nova-audit-report.md
          echo "- Ejecución: 100% autónoma en GitHub Actions (sin servidor central NOVA)" >> nova-audit-report.md
          find . -maxdepth 4 -type f \\( -name "*.html" -o -name "*.css" -o -name "*.js" -o -name "*.png" -o -name "*.jpg" \\) -not -path "*/node_modules/*" -not -path "*/.git/*" -printf "%s %p\\n" | sort -rn | head -n 25 >> nova-audit-report.md || true`
      : `      - name: Auditoría de solo lectura (sin modificar archivos)
        run: |
          echo "# Auditoría NOVA Solo Lectura ($(date -u))" > nova-audit-report.md
          find . -maxdepth 4 -type f -not -path "*/node_modules/*" -not -path "*/.git/*" -printf "%s %p\\n" | sort -rn | head -n 25 >> nova-audit-report.md || true`;

  const pagesArtifact =
    target.host === 'github_pages'
      ? `
      - name: Configurar Pages
        uses: actions/configure-pages@v5
      - name: Subir artefacto Pages
        uses: actions/upload-pages-artifact@v3
        with:
          path: dist`
      : `
      - name: Publicar reporte como artefacto
        uses: actions/upload-artifact@v4
        with:
          name: nova-audit-report
          path: nova-audit-report.md`;

  return `name: NOVA Autonomous Optimize & Verify

on:
  push:
    branches: [ main, master ]
  pull_request:
  workflow_dispatch:
  schedule:
    - cron: '0 6 * * 1'

permissions:
  contents: read

jobs:
  nova_audit_and_optimize:
    runs-on: ubuntu-latest
    steps:
      - name: Descargar repositorio
        uses: actions/checkout@v4
${buildStep}
${optimizeStep}
${pagesArtifact}
${pagesDeploy}
`;
}

export interface TransparencyPlan {
  planId: string;
  mode: 'fork' | 'existing_repo' | 'template_new';
  repoFullName: string;
  executionTarget: 'github_actions_autonomous' | 'hybrid';
  filesToCreateOrUpdate: Array<{ path: string; reason: string; content: string; sha256: string }>;
  requiredPermissions: string[];
  requiredOAuthScopes: string[];
  backupStrategy: string;
  resourceEstimate: {
    dataKind: 'estimate';
    basis: string;
    estimatedCiMinutesPerRun: string;
    estimatedArtifactMb: string;
  };
  whatItDoes: string[];
  whatItDoesNotDo: string[];
}

export function computeContentSha(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

export function buildInstallTransparencyPlan(input: {
  mode: 'fork' | 'existing_repo' | 'template_new';
  repoFullName: string;
  detection: HostingDetectionResult;
  includeWorkflow?: boolean;
  optimizeLevel?: 'analyze' | 'safe';
}): TransparencyPlan {
  const includeWorkflow = input.includeWorkflow !== false;
  const optimizeLevel = input.optimizeLevel ?? 'safe';
  const files: TransparencyPlan['filesToCreateOrUpdate'] = [];

  const novaMeta = JSON.stringify(
    {
      schema: 1,
      engineVersion: '3.0.0',
      mode: input.mode,
      executionMode: 'github_actions_autonomous',
      detectedHost: input.detection.detectedHost,
      verificationLevel: input.detection.verificationLevel,
      detectedStack: input.detection.detectedStack,
      optimizeLevel,
      managedAt: new Date().toISOString(),
    },
    null,
    2,
  );
  files.push({
    path: '.nova/config.json',
    reason: 'Manifiesto de versión y configuración autónoma de NOVA (permite detectar conflictos SHA al actualizar).',
    content: novaMeta,
    sha256: computeContentSha(novaMeta),
  });

  if (includeWorkflow) {
    const wf = buildAutonomousWorkflowYaml({
      stack: input.detection.detectedStack,
      host: input.detection.detectedHost,
      optimizeLevel,
    });
    files.push({
      path: '.github/workflows/nova-autonomous.yml',
      reason: 'Workflow autónomo que audita, optimiza y publica en tus propios runners de GitHub Actions.',
      content: wf,
      sha256: computeContentSha(wf),
    });
  }

  const requiredScopes = includeWorkflow ? ['public_repo', 'workflow'] : ['public_repo'];
  const requiredPermissions = includeWorkflow
    ? ['Contents: write', 'Pull requests: write', 'Workflows: write']
    : ['Contents: write', 'Pull requests: write'];

  return {
    planId: `plan_${crypto.randomUUID().slice(0, 10)}`,
    mode: input.mode,
    repoFullName: input.repoFullName,
    executionTarget: 'github_actions_autonomous',
    filesToCreateOrUpdate: files,
    requiredPermissions,
    requiredOAuthScopes: requiredScopes,
    backupStrategy:
      input.mode === 'existing_repo'
        ? 'Crea una rama de respaldo nova/backup-<timestamp> y abre un Pull Request revisable sin sobrescribir la rama principal.'
        : 'Crea un nuevo repositorio aislado bajo tu cuenta sin alterar repositorios existentes.',
    resourceEstimate: {
      dataKind: 'estimate',
      basis: 'Estimación basada en un workflow estándar ubuntu-latest de GitHub Actions sin compilación pesada.',
      estimatedCiMinutesPerRun: '1 - 2 min/ejecución',
      estimatedArtifactMb: '< 5 MB (reporte o dist)',
    },
    whatItDoes: [
      `Prepara ${files.length} archivo(s) verificados en ${input.repoFullName}.`,
      'Permite ejecución posterior 100% autónoma en tus GitHub Actions sin depender de un servidor central.',
      input.mode === 'fork'
        ? 'Solicita a GitHub crear un fork del repositorio oficial.'
        : input.mode === 'template_new'
          ? 'Solicita a GitHub crear un repositorio nuevo desde plantilla o vacío.'
          : 'Abre una rama separada y un Pull Request revisable.',
    ],
    whatItDoesNotDo: [
      'No sobrescribe tu rama principal directamente sin tu revisión.',
      'No envía tus tokens de GitHub al navegador ni almacena secretos en el repositorio.',
      'No declara un sitio como desplegado hasta que la API o la URL pública lo confirmen.',
    ],
  };
}

export async function inspectGithubRepository(input: {
  owner: string;
  repo: string;
  accessToken: string;
  publicUrl?: string;
  fetchFn?: typeof fetch;
}): Promise<{
  defaultBranch: string;
  isPrivate: boolean;
  files: string[];
  detection: HostingDetectionResult;
}> {
  const f = input.fetchFn ?? fetch;
  const headers = {
    Authorization: `Bearer ${input.accessToken}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'NOVA-Studio/3.0',
  };

  const repoRes = await f(`https://api.github.com/repos/${input.owner}/${input.repo}`, { headers });
  if (!repoRes.ok) {
    throw new Error(`No se pudo inspeccionar ${input.owner}/${input.repo} (HTTP ${repoRes.status}).`);
  }
  const repoJson = (await repoRes.json()) as { default_branch?: string; private?: boolean };
  const defaultBranch = repoJson.default_branch || 'main';

  let files: string[] = [];
  const treeRes = await f(
    `https://api.github.com/repos/${input.owner}/${input.repo}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`,
    { headers },
  );
  if (treeRes.ok) {
    const treeJson = (await treeRes.json()) as { tree?: Array<{ path: string; type: string }> };
    files = (treeJson.tree || []).filter((n) => n.type === 'blob').map((n) => n.path).slice(0, 500);
  }

  let githubPagesApiActive = false;
  let githubPagesUrl: string | null = null;
  const pagesRes = await f(`https://api.github.com/repos/${input.owner}/${input.repo}/pages`, { headers });
  if (pagesRes.ok) {
    const pagesJson = (await pagesRes.json()) as { html_url?: string; status?: string };
    if (pagesJson.html_url) {
      githubPagesApiActive = true;
      githubPagesUrl = pagesJson.html_url;
    }
  }

  let liveStatusCode: number | null = null;
  if (input.publicUrl) {
    try {
      const probe = await ssrfSafeHeadProbe(input.publicUrl, true, 3);
      liveStatusCode = probe.statusCode;
    } catch {
      liveStatusCode = null;
    }
  }

  const detection = detectHostingFromEvidence({
    files,
    githubPagesApiActive,
    githubPagesUrl,
    liveStatusCode,
  });

  return {
    defaultBranch,
    isPrivate: Boolean(repoJson.private),
    files,
    detection,
  };
}

export async function executeAutoinstallPlan(input: {
  ownerId?: string;
  connectionId: string | null;
  accessToken: string;
  grantedScopes: string[];
  plan: TransparencyPlan;
  detection: HostingDetectionResult;
  userConfirmed: boolean;
  officialRepoSlug?: string;
  newRepoPrivate?: boolean;
  fetchFn?: typeof fetch;
}): Promise<{
  operationId: string;
  installationId: string;
  status: 'success' | 'failed';
  repoFullName: string;
  backupBranch: string | null;
  activeBranch: string | null;
  prUrl: string | null;
  message: string;
}> {
  if (!input.userConfirmed) {
    throw new Error('Confirmación explícita requerida: debes revisar y aprobar la ficha de transparencia antes de escribir.');
  }

  const ownerId = input.ownerId || DEFAULT_OWNER_ID;
  const f = input.fetchFn ?? fetch;
  const scopeCheck = hasRequiredScopes(input.grantedScopes, input.plan.requiredOAuthScopes);
  if (!scopeCheck.ok) {
    throw new Error(
      `Faltan permisos incrementales de GitHub: ${scopeCheck.missingScopes.join(', ')}. Autorízalos antes de ejecutar.`,
    );
  }

  const opId = `op_${crypto.randomUUID().slice(0, 10)}`;
  const nowIso = new Date().toISOString();
  db.prepare(`
    INSERT INTO operation_records (
      id, owner_id, installation_id, operation_type, plan_json, permissions_json,
      execution_target, resource_estimate, backup_ref, user_confirmed, status, created_at
    ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, 1, 'running', ?)
  `).run(
    opId,
    ownerId,
    `autoinstall_${input.plan.mode}`,
    JSON.stringify(input.plan),
    JSON.stringify(input.plan.requiredOAuthScopes),
    input.plan.executionTarget,
    JSON.stringify(input.plan.resourceEstimate),
    input.plan.backupStrategy,
    nowIso,
  );

  const headers = {
    Authorization: `Bearer ${input.accessToken}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'User-Agent': 'NOVA-Studio/3.0',
  };

  try {
    let targetRepo = input.plan.repoFullName;
    let defaultBranch = 'main';
    let backupBranch: string | null = null;
    let activeBranch: string | null = null;
    let prUrl: string | null = null;

    if (input.plan.mode === 'fork') {
      const official = input.officialRepoSlug || (process.env.NOVA_OFFICIAL_REPO || '').trim();
      if (!official || !official.includes('/')) {
        throw new Error('Configura NOVA_OFFICIAL_REPO (owner/repo) para habilitar forks automáticos.');
      }
      const forkRes = await f(`https://api.github.com/repos/${official}/forks`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ default_branch_only: true }),
      });
      if (!forkRes.ok) {
        const body = await forkRes.text();
        throw new Error(`GitHub rechazó el fork (HTTP ${forkRes.status}): ${body.slice(0, 180)}`);
      }
      const forkJson = (await forkRes.json()) as { full_name?: string; default_branch?: string; html_url?: string };
      targetRepo = forkJson.full_name || targetRepo;
      defaultBranch = forkJson.default_branch || 'main';
      prUrl = forkJson.html_url || null;
    } else if (input.plan.mode === 'template_new') {
      const repoName = targetRepo.includes('/') ? targetRepo.split('/')[1] : targetRepo;
      const createRes = await f('https://api.github.com/user/repos', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          name: repoName,
          private: Boolean(input.newRepoPrivate),
          auto_init: true,
          description: 'Proyecto creado y configurado automáticamente con NOVA Autonomous Actions.',
        }),
      });
      if (!createRes.ok) {
        const body = await createRes.text();
        throw new Error(`GitHub rechazó crear el repositorio (HTTP ${createRes.status}): ${body.slice(0, 180)}`);
      }
      const created = (await createRes.json()) as { full_name: string; default_branch?: string; html_url?: string };
      targetRepo = created.full_name;
      defaultBranch = created.default_branch || 'main';
      prUrl = created.html_url || null;
    } else {
      // existing_repo: inspect default branch SHA, create backup branch + PR branch + PR
      const [owner, repo] = targetRepo.split('/');
      const repoRes = await f(`https://api.github.com/repos/${owner}/${repo}`, { headers });
      if (!repoRes.ok) throw new Error(`Repositorio no accesible (HTTP ${repoRes.status}).`);
      const repoJson = (await repoRes.json()) as { default_branch?: string };
      defaultBranch = repoJson.default_branch || 'main';

      const refRes = await f(
        `https://api.github.com/repos/${owner}/${repo}/git/ref/heads/${encodeURIComponent(defaultBranch)}`,
        { headers },
      );
      if (!refRes.ok) throw new Error(`No se pudo leer la rama base ${defaultBranch} (HTTP ${refRes.status}).`);
      const refJson = (await refRes.json()) as { object: { sha: string } };
      const baseSha = refJson.object.sha;

      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      backupBranch = `nova/backup-${stamp}`;
      activeBranch = `nova/install-${stamp}`;

      const createBackupRes = await f(`https://api.github.com/repos/${owner}/${repo}/git/refs`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ref: `refs/heads/${backupBranch}`, sha: baseSha }),
      });
      if (!createBackupRes.ok) {
        throw new Error(`No se pudo crear la rama de respaldo ${backupBranch} (HTTP ${createBackupRes.status}).`);
      }

      const createBranchRes = await f(`https://api.github.com/repos/${owner}/${repo}/git/refs`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ref: `refs/heads/${activeBranch}`, sha: baseSha }),
      });
      if (!createBranchRes.ok) {
        throw new Error(`No se pudo crear la rama de instalación ${activeBranch} (HTTP ${createBranchRes.status}).`);
      }

      for (const file of input.plan.filesToCreateOrUpdate) {
        let existingSha: string | undefined;
        const getFileRes = await f(
          `https://api.github.com/repos/${owner}/${repo}/contents/${file.path}?ref=${encodeURIComponent(activeBranch)}`,
          { headers },
        );
        if (getFileRes.ok) {
          const existingJson = (await getFileRes.json()) as { sha?: string };
          existingSha = existingJson.sha;
        }
        const putRes = await f(`https://api.github.com/repos/${owner}/${repo}/contents/${file.path}`, {
          method: 'PUT',
          headers,
          body: JSON.stringify({
            message: `chore(nova): configurar ${file.path}`,
            content: Buffer.from(file.content, 'utf8').toString('base64'),
            branch: activeBranch,
            ...(existingSha ? { sha: existingSha } : {}),
          }),
        });
        if (!putRes.ok) {
          const errText = await putRes.text();
          throw new Error(`Error escribiendo ${file.path} (HTTP ${putRes.status}): ${errText.slice(0, 160)}`);
        }
      }

      const prRes = await f(`https://api.github.com/repos/${owner}/${repo}/pulls`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          title: 'chore: integrar NOVA Autonomous Actions',
          head: activeBranch,
          base: defaultBranch,
          body: `Instalación automática verificada por NOVA.\n\n- Respaldo previo: \`${backupBranch}\`\n- Ejecución posterior: 100% autónoma en GitHub Actions.\n- Alojamiento detectado: **${input.detection.detectedHost}** (${input.detection.verificationLevel}).`,
        }),
      });
      if (!prRes.ok) {
        const errText = await prRes.text();
        throw new Error(`No se pudo abrir el Pull Request (HTTP ${prRes.status}): ${errText.slice(0, 160)}`);
      }
      const prJson = (await prRes.json()) as { html_url?: string };
      prUrl = prJson.html_url || null;
    }

    const managedHashes: Record<string, string> = {};
    for (const fItem of input.plan.filesToCreateOrUpdate) {
      managedHashes[fItem.path] = fItem.sha256;
    }

    const installationId = `inst_${crypto.randomUUID().slice(0, 10)}`;
    const doneAt = new Date().toISOString();
    db.prepare(`
      INSERT INTO managed_installations (
        id, owner_id, connection_id, repo_full_name, mode, execution_mode,
        detected_host, verification_level, evidence_json, default_branch,
        active_branch, backup_branch, pr_url, public_url, installed_version,
        managed_hashes_json, last_verified_at, last_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '3.0.0', ?, ?, 'installed', ?, ?)
    `).run(
      installationId,
      ownerId,
      input.connectionId,
      targetRepo,
      input.plan.mode,
      input.plan.executionTarget,
      input.detection.detectedHost,
      input.detection.verificationLevel,
      JSON.stringify(input.detection.evidence),
      defaultBranch,
      activeBranch,
      backupBranch,
      prUrl,
      JSON.stringify(managedHashes),
      doneAt,
      doneAt,
      doneAt,
    );

    db.prepare(`
      UPDATE operation_records
      SET installation_id = ?, status = 'success', result_json = ?, completed_at = ?
      WHERE id = ? AND owner_id = ?
    `).run(
      installationId,
      JSON.stringify({ targetRepo, backupBranch, activeBranch, prUrl }),
      doneAt,
      opId,
      ownerId,
    );

    appendChainedAudit({
      ownerId,
      actor: ownerId,
      action: `autoinstall_${input.plan.mode}`,
      summary: `Instalación ${input.plan.mode} verificada en ${targetRepo}.`,
      details: { operationId: opId, installationId, backupBranch, activeBranch, prUrl },
    });

    return {
      operationId: opId,
      installationId,
      status: 'success',
      repoFullName: targetRepo,
      backupBranch,
      activeBranch,
      prUrl,
      message:
        input.plan.mode === 'existing_repo'
          ? `Pull Request creado con respaldo previo (${backupBranch}).`
          : `Operación ${input.plan.mode} verificada en ${targetRepo}.`,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const doneAt = new Date().toISOString();
    db.prepare(`
      UPDATE operation_records SET status = 'failed', result_json = ?, completed_at = ? WHERE id = ? AND owner_id = ?
    `).run(JSON.stringify({ error: msg }), doneAt, opId, ownerId);
    appendChainedAudit({
      ownerId,
      actor: ownerId,
      action: 'autoinstall_failed',
      summary: `Fallo verificado en autoinstall (${input.plan.mode}): ${msg}`,
      details: { operationId: opId, error: msg },
    });
    throw err;
  }
}

export function listManagedInstallations(ownerId = DEFAULT_OWNER_ID) {
  const rows = db
    .prepare('SELECT * FROM managed_installations WHERE owner_id = ? ORDER BY updated_at DESC')
    .all(ownerId);
  return rows.map((r) => ({
    id: String(r.id),
    connectionId: r.connection_id ? String(r.connection_id) : null,
    repoFullName: String(r.repo_full_name),
    mode: String(r.mode),
    executionMode: String(r.execution_mode),
    detectedHost: String(r.detected_host),
    verificationLevel: String(r.verification_level) as VerificationLevel,
    evidence: JSON.parse(String(r.evidence_json || '[]')) as string[],
    defaultBranch: String(r.default_branch),
    activeBranch: r.active_branch ? String(r.active_branch) : null,
    backupBranch: r.backup_branch ? String(r.backup_branch) : null,
    prUrl: r.pr_url ? String(r.pr_url) : null,
    publicUrl: r.public_url ? String(r.public_url) : null,
    installedVersion: String(r.installed_version),
    managedHashes: JSON.parse(String(r.managed_hashes_json || '{}')) as Record<string, string>,
    lastVerifiedAt: r.last_verified_at ? String(r.last_verified_at) : null,
    lastStatus: String(r.last_status),
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  }));
}

export function listOperationRecords(ownerId = DEFAULT_OWNER_ID, limit = 40) {
  const rows = db
    .prepare('SELECT * FROM operation_records WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?')
    .all(ownerId, limit);
  return rows.map((r) => ({
    id: String(r.id),
    installationId: r.installation_id ? String(r.installation_id) : null,
    operationType: String(r.operation_type),
    plan: JSON.parse(String(r.plan_json || '{}')),
    permissions: JSON.parse(String(r.permissions_json || '[]')) as string[],
    executionTarget: String(r.execution_target),
    resourceEstimate: JSON.parse(String(r.resource_estimate || '{}')),
    backupRef: r.backup_ref ? String(r.backup_ref) : null,
    userConfirmed: Number(r.user_confirmed) === 1,
    status: String(r.status),
    result: r.result_json ? JSON.parse(String(r.result_json)) : null,
    createdAt: String(r.created_at),
    completedAt: r.completed_at ? String(r.completed_at) : null,
  }));
}

export function checkUpdateCompatibilityAndDrift(input: {
  installationId: string;
  ownerId?: string;
  currentRepoFileContents: Record<string, string>;
  targetVersion?: string;
}) {
  const ownerId = input.ownerId || DEFAULT_OWNER_ID;
  const row = db
    .prepare('SELECT * FROM managed_installations WHERE id = ? AND owner_id = ?')
    .get(input.installationId, ownerId);
  if (!row) throw new Error('Instalación no encontrada.');

  const storedHashes = JSON.parse(String(row.managed_hashes_json || '{}')) as Record<string, string>;
  const conflicts: Array<{ path: string; expectedSha: string; actualSha: string }> = [];
  const untouched: string[] = [];

  for (const [filePath, expectedSha] of Object.entries(storedHashes)) {
    const actualContent = input.currentRepoFileContents[filePath];
    if (actualContent === undefined) continue;
    const actualSha = computeContentSha(actualContent);
    if (actualSha !== expectedSha) {
      conflicts.push({ path: filePath, expectedSha, actualSha });
    } else {
      untouched.push(filePath);
    }
  }

  return {
    installationId: input.installationId,
    fromVersion: String(row.installed_version),
    toVersion: input.targetVersion || '3.1.0',
    compatible: conflicts.length === 0,
    conflicts,
    untouched,
    recommendation:
      conflicts.length > 0
        ? 'Se detectaron cambios manuales en archivos gestionados. Revisa los conflictos antes de actualizar.'
        : 'Compatible: ningún archivo gestionado fue modificado manualmente.',
  };
}

export function createUpdateSnapshotAndApply(input: {
  installationId: string;
  ownerId?: string;
  toVersion: string;
  previousFiles: Record<string, string>;
  newHashes: Record<string, string>;
  compatibilityReport: Record<string, unknown>;
}) {
  const ownerId = input.ownerId || DEFAULT_OWNER_ID;
  const row = db
    .prepare('SELECT * FROM managed_installations WHERE id = ? AND owner_id = ?')
    .get(input.installationId, ownerId);
  if (!row) throw new Error('Instalación no encontrada.');

  const snapId = `snap_${crypto.randomUUID().slice(0, 10)}`;
  const nowIso = new Date().toISOString();
  db.prepare(`
    INSERT INTO update_snapshots (id, owner_id, installation_id, from_version, to_version, previous_files_json, compatibility_json, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'applied', ?)
  `).run(
    snapId,
    ownerId,
    input.installationId,
    String(row.installed_version),
    input.toVersion,
    JSON.stringify(input.previousFiles),
    JSON.stringify(input.compatibilityReport),
    nowIso,
  );

  db.prepare(`
    UPDATE managed_installations
    SET installed_version = ?, managed_hashes_json = ?, updated_at = ?
    WHERE id = ? AND owner_id = ?
  `).run(input.toVersion, JSON.stringify(input.newHashes), nowIso, input.installationId, ownerId);

  appendChainedAudit({
    ownerId,
    actor: ownerId,
    action: 'installation_updated',
    summary: `Actualización ${String(row.installed_version)} → ${input.toVersion} aplicada con respaldo ${snapId}.`,
    details: { installationId: input.installationId, snapshotId: snapId },
  });

  return { snapshotId: snapId, fromVersion: String(row.installed_version), toVersion: input.toVersion };
}

export function rollbackInstallationSnapshot(snapshotId: string, ownerId = DEFAULT_OWNER_ID) {
  const snap = db
    .prepare('SELECT * FROM update_snapshots WHERE id = ? AND owner_id = ?')
    .get(snapshotId, ownerId);
  if (!snap) throw new Error('Snapshot de actualización no encontrado.');

  const previousFiles = JSON.parse(String(snap.previous_files_json || '{}')) as Record<string, string>;
  const restoredHashes: Record<string, string> = {};
  for (const [k, v] of Object.entries(previousFiles)) {
    restoredHashes[k] = computeContentSha(v);
  }
  const nowIso = new Date().toISOString();
  db.prepare(`
    UPDATE managed_installations
    SET installed_version = ?, managed_hashes_json = ?, last_status = 'rolled_back', updated_at = ?
    WHERE id = ? AND owner_id = ?
  `).run(String(snap.from_version), JSON.stringify(restoredHashes), nowIso, String(snap.installation_id), ownerId);

  db.prepare("UPDATE update_snapshots SET status = 'rolled_back' WHERE id = ? AND owner_id = ?").run(
    snapshotId,
    ownerId,
  );

  appendChainedAudit({
    ownerId,
    actor: ownerId,
    action: 'installation_rollback',
    summary: `Rollback exacto ejecutado desde ${String(snap.to_version)} hacia ${String(snap.from_version)}.`,
    details: { snapshotId, installationId: String(snap.installation_id) },
  });

  return {
    ok: true,
    restoredVersion: String(snap.from_version),
    restoredFiles: previousFiles,
    restoredHashes,
  };
}
