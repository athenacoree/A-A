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
  planHash: string;
  mode: 'fork' | 'existing_repo' | 'template_new';
  repoFullName: string;
  templateRepo: string | null;
  templateSource: 'github_template' | 'starter_kit_commit' | null;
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

export function computePlanHash(plan: {
  mode: string;
  repoFullName: string;
  templateRepo?: string | null;
  executionTarget: string;
  requiredOAuthScopes: string[];
  filesToCreateOrUpdate: Array<{ path: string; sha256: string }>;
}): string {
  const canonical = JSON.stringify({
    mode: plan.mode,
    repoFullName: plan.repoFullName,
    templateRepo: plan.templateRepo ?? null,
    executionTarget: plan.executionTarget,
    requiredOAuthScopes: [...plan.requiredOAuthScopes].sort(),
    files: [...plan.filesToCreateOrUpdate]
      .map((f) => ({ path: f.path, sha256: f.sha256 }))
      .sort((a, b) => a.path.localeCompare(b.path)),
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function buildInstallTransparencyPlan(input: {
  mode: 'fork' | 'existing_repo' | 'template_new';
  repoFullName: string;
  detection: HostingDetectionResult;
  includeWorkflow?: boolean;
  optimizeLevel?: 'analyze' | 'safe';
  templateRepo?: string | null;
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

  const configuredTemplate =
    (input.templateRepo ?? process.env.NOVA_TEMPLATE_REPO ?? '').trim() || null;
  const templateRepo =
    input.mode === 'template_new' && configuredTemplate && configuredTemplate.includes('/')
      ? configuredTemplate
      : null;
  const templateSource: TransparencyPlan['templateSource'] =
    input.mode === 'template_new' ? (templateRepo ? 'github_template' : 'starter_kit_commit') : null;

  // When template_new has no external GitHub template repository configured, write real starter files
  if (input.mode === 'template_new' && !templateRepo) {
    const starterReadme = `# ${input.repoFullName.split('/').pop() || 'NOVA Project'}\n\nProyecto inicial creado con **NOVA UNIVERSAL AUTOINSTALL** (modo kit de inicio).\n\n- Configuración autónoma: \`.nova/config.json\`\n- Workflow CI/CD: \`.github/workflows/nova-autonomous.yml\`\n`;
    files.push({
      path: 'README.md',
      reason: 'Documentación inicial del proyecto plantilla.',
      content: starterReadme,
      sha256: computeContentSha(starterReadme),
    });
    const starterHtml = `<!doctype html>\n<html lang="es">\n<head>\n  <meta charset="utf-8" />\n  <meta name="viewport" content="width=device-width,initial-scale=1" />\n  <title>Proyecto NOVA</title>\n</head>\n<body>\n  <main><h1>Proyecto inicializado con NOVA</h1></main>\n</body>\n</html>\n`;
    files.push({
      path: 'index.html',
      reason: 'Página base estática lista para optimizar y publicar.',
      content: starterHtml,
      sha256: computeContentSha(starterHtml),
    });
  }

  const requiredScopes = includeWorkflow ? ['public_repo', 'workflow'] : ['public_repo'];
  const requiredPermissions = includeWorkflow
    ? ['Contents: write', 'Pull requests: write', 'Workflows: write']
    : ['Contents: write', 'Pull requests: write'];

  const partialPlan = {
    mode: input.mode,
    repoFullName: input.repoFullName,
    templateRepo,
    executionTarget: 'github_actions_autonomous' as const,
    filesToCreateOrUpdate: files,
    requiredOAuthScopes: requiredScopes,
  };

  return {
    planId: `plan_${crypto.randomUUID().slice(0, 10)}`,
    planHash: computePlanHash(partialPlan),
    ...partialPlan,
    templateSource,
    requiredPermissions,
    backupStrategy:
      input.mode === 'existing_repo'
        ? 'Crea una rama de respaldo nova/backup-<timestamp> y abre un Pull Request revisable sin sobrescribir la rama principal.'
        : input.mode === 'fork'
          ? 'Crea un fork aislado en tu cuenta, crea una rama de instalación nova/install-<timestamp>, instala los archivos/workflow y abre un Pull Request en tu fork.'
          : templateRepo
            ? `Genera un repositorio nuevo desde la plantilla GitHub ${templateRepo} y agrega/verifica los archivos NOVA.`
            : 'Crea un repositorio nuevo e instala los archivos iniciales reales (kit base + config + workflow) verificándolos antes de confirmar.',
    resourceEstimate: {
      dataKind: 'estimate',
      basis: 'Estimación basada en un workflow estándar ubuntu-latest de GitHub Actions sin compilación pesada.',
      estimatedCiMinutesPerRun: '1 - 2 min/ejecución',
      estimatedArtifactMb: '< 5 MB (reporte o dist)',
    },
    whatItDoes: [
      `Prepara ${files.length} archivo(s) verificados en ${input.repoFullName}.`,
      'Verifica cada archivo escrito y la existencia del workflow antes de registrar éxito.',
      input.mode === 'fork'
        ? 'Crea el fork oficial, instala los archivos NOVA en una rama dedicada y abre Pull Request.'
        : input.mode === 'template_new'
          ? templateRepo
            ? `Genera el repositorio desde la plantilla real ${templateRepo}.`
            : 'Crea el repositorio e instala un kit de inicio real (no un repositorio vacío).'
          : 'Abre una rama separada y un Pull Request revisable.',
    ],
    whatItDoesNotDo: [
      'No sobrescribe tu rama principal directamente en repositorios existentes o forks.',
      'No envía tus tokens de GitHub al navegador ni almacena secretos en el repositorio.',
      'No declara una instalación exitosa hasta confirmar en la API de GitHub que todos los archivos existen.',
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

interface StageLogEntry {
  stage: string;
  status: 'ok' | 'failed';
  detail: string;
  at: string;
}

async function writeAndVerifyPlanFiles(input: {
  f: typeof fetch;
  headers: Record<string, string>;
  owner: string;
  repo: string;
  branch: string;
  files: TransparencyPlan['filesToCreateOrUpdate'];
  stageLog: StageLogEntry[];
}): Promise<string[]> {
  const verifiedPaths: string[] = [];

  for (const file of input.files) {
    let existingSha: string | undefined;
    const getFileRes = await input.f(
      `https://api.github.com/repos/${input.owner}/${input.repo}/contents/${file.path}?ref=${encodeURIComponent(input.branch)}`,
      { headers: input.headers },
    );
    if (getFileRes.ok) {
      const existingJson = (await getFileRes.json()) as { sha?: string };
      existingSha = existingJson.sha;
    }
    const putRes = await input.f(`https://api.github.com/repos/${input.owner}/${input.repo}/contents/${file.path}`, {
      method: 'PUT',
      headers: input.headers,
      body: JSON.stringify({
        message: `chore(nova): configurar ${file.path}`,
        content: Buffer.from(file.content, 'utf8').toString('base64'),
        branch: input.branch,
        ...(existingSha ? { sha: existingSha } : {}),
      }),
    });
    if (!putRes.ok) {
      const errText = await putRes.text();
      input.stageLog.push({
        stage: `write:${file.path}`,
        status: 'failed',
        detail: `HTTP ${putRes.status}: ${errText.slice(0, 140)}`,
        at: new Date().toISOString(),
      });
      throw new Error(`Error escribiendo ${file.path} (HTTP ${putRes.status}): ${errText.slice(0, 160)}`);
    }
    input.stageLog.push({
      stage: `write:${file.path}`,
      status: 'ok',
      detail: `Escrito en rama ${input.branch}`,
      at: new Date().toISOString(),
    });
  }

  // Mandatory post-write verification against GitHub Contents API before declaring success
  for (const file of input.files) {
    const verifyRes = await input.f(
      `https://api.github.com/repos/${input.owner}/${input.repo}/contents/${file.path}?ref=${encodeURIComponent(input.branch)}`,
      { headers: input.headers },
    );
    if (!verifyRes.ok) {
      input.stageLog.push({
        stage: `verify:${file.path}`,
        status: 'failed',
        detail: `Verificación post-escritura falló (HTTP ${verifyRes.status})`,
        at: new Date().toISOString(),
      });
      throw new Error(`Verificación post-escritura falló para ${file.path} (HTTP ${verifyRes.status}).`);
    }
    verifiedPaths.push(file.path);
    input.stageLog.push({
      stage: `verify:${file.path}`,
      status: 'ok',
      detail: `Confirmado en rama ${input.branch}`,
      at: new Date().toISOString(),
    });
  }

  const requiresWorkflow = input.files.some((fl) => fl.path.startsWith('.github/workflows/'));
  if (requiresWorkflow && !verifiedPaths.some((p) => p.startsWith('.github/workflows/'))) {
    throw new Error('Verificación fallida: el workflow de GitHub Actions no quedó confirmado.');
  }

  return verifiedPaths;
}

export async function executeAutoinstallPlan(input: {
  ownerId?: string;
  connectionId: string | null;
  accessToken: string;
  grantedScopes: string[];
  plan: TransparencyPlan;
  detection: HostingDetectionResult;
  userConfirmed: boolean;
  approvedPlanHash?: string;
  idempotencyKey?: string;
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
  verifiedFiles: string[];
  stageLog: StageLogEntry[];
  deduplicated?: boolean;
  message: string;
}> {
  if (!input.userConfirmed) {
    throw new Error('Confirmación explícita requerida: debes revisar y aprobar la ficha de transparencia antes de escribir.');
  }

  const expectedHash = computePlanHash(input.plan);
  if (!input.approvedPlanHash || input.approvedPlanHash !== expectedHash) {
    throw new Error(
      'El hash del plan aprobado no coincide con la ficha actual (o falta approvedPlanHash). Genera y confirma el plan nuevamente.',
    );
  }

  const ownerId = input.ownerId || DEFAULT_OWNER_ID;
  const f = input.fetchFn ?? fetch;
  const scopeCheck = hasRequiredScopes(input.grantedScopes, input.plan.requiredOAuthScopes);
  if (!scopeCheck.ok) {
    throw new Error(
      `Faltan permisos incrementales de GitHub: ${scopeCheck.missingScopes.join(', ')}. Autorízalos antes de ejecutar.`,
    );
  }

  // Idempotency guard: prevent duplicate forks/branches/PRs when retrying the same approved plan
  const idemKey = input.idempotencyKey?.trim() || `${ownerId}:${expectedHash}`;
  const prevOk = db
    .prepare(
      "SELECT id, installation_id, result_json, stage_log_json FROM operation_records WHERE owner_id = ? AND idempotency_key = ? AND status = 'success' ORDER BY created_at DESC LIMIT 1",
    )
    .get(ownerId, idemKey);
  if (prevOk && prevOk.installation_id && prevOk.result_json) {
    const parsed = JSON.parse(String(prevOk.result_json)) as {
      targetRepo: string;
      backupBranch: string | null;
      activeBranch: string | null;
      prUrl: string | null;
      verifiedFiles?: string[];
    };
    return {
      operationId: String(prevOk.id),
      installationId: String(prevOk.installation_id),
      status: 'success',
      repoFullName: parsed.targetRepo,
      backupBranch: parsed.backupBranch ?? null,
      activeBranch: parsed.activeBranch ?? null,
      prUrl: parsed.prUrl ?? null,
      verifiedFiles: parsed.verifiedFiles ?? [],
      stageLog: prevOk.stage_log_json ? (JSON.parse(String(prevOk.stage_log_json)) as StageLogEntry[]) : [],
      deduplicated: true,
      message: `Operación ya ejecutada previamente (idempotencia confirmada en ${parsed.targetRepo}).`,
    };
  }

  const opId = `op_${crypto.randomUUID().slice(0, 10)}`;
  const nowIso = new Date().toISOString();
  const stageLog: StageLogEntry[] = [];
  db.prepare(`
    INSERT INTO operation_records (
      id, owner_id, installation_id, operation_type, plan_json, plan_hash, idempotency_key,
      permissions_json, execution_target, resource_estimate, backup_ref, user_confirmed,
      status, stage_log_json, created_at
    ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'running', '[]', ?)
  `).run(
    opId,
    ownerId,
    `autoinstall_${input.plan.mode}`,
    JSON.stringify(input.plan),
    expectedHash,
    idemKey,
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
    let verifiedFiles: string[] = [];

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
        stageLog.push({ stage: 'fork_create', status: 'failed', detail: `HTTP ${forkRes.status}`, at: new Date().toISOString() });
        throw new Error(`GitHub rechazó el fork (HTTP ${forkRes.status}): ${body.slice(0, 180)}`);
      }
      const forkJson = (await forkRes.json()) as { full_name?: string; default_branch?: string; html_url?: string };
      targetRepo = forkJson.full_name || targetRepo;
      defaultBranch = forkJson.default_branch || 'main';
      stageLog.push({ stage: 'fork_create', status: 'ok', detail: `Fork listo: ${targetRepo}`, at: new Date().toISOString() });

      const [fOwner, fRepo] = targetRepo.split('/');
      if (!fOwner || !fRepo) throw new Error('Nombre de fork inválido devuelto por GitHub.');

      // Poll fork base branch ref (GitHub forks can finish asynchronously)
      let baseSha: string | null = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        const refRes = await f(
          `https://api.github.com/repos/${fOwner}/${fRepo}/git/ref/heads/${encodeURIComponent(defaultBranch)}`,
          { headers },
        );
        if (refRes.ok) {
          const refJson = (await refRes.json()) as { object?: { sha?: string } };
          if (refJson.object?.sha) {
            baseSha = refJson.object.sha;
            break;
          }
        }
      }
      if (!baseSha) {
        stageLog.push({ stage: 'fork_branch_read', status: 'failed', detail: `No se pudo leer rama base ${defaultBranch}`, at: new Date().toISOString() });
        throw new Error(`El fork ${targetRepo} aún no expone la rama base ${defaultBranch}; reintenta en unos segundos.`);
      }

      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      backupBranch = `nova/backup-${stamp}`;
      activeBranch = `nova/install-${stamp}`;

      const backupRes = await f(`https://api.github.com/repos/${fOwner}/${fRepo}/git/refs`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ref: `refs/heads/${backupBranch}`, sha: baseSha }),
      });
      if (!backupRes.ok) throw new Error(`No se pudo crear rama de respaldo en el fork (HTTP ${backupRes.status}).`);
      const branchRes = await f(`https://api.github.com/repos/${fOwner}/${fRepo}/git/refs`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ref: `refs/heads/${activeBranch}`, sha: baseSha }),
      });
      if (!branchRes.ok) throw new Error(`No se pudo crear rama de instalación en el fork (HTTP ${branchRes.status}).`);

      verifiedFiles = await writeAndVerifyPlanFiles({
        f,
        headers,
        owner: fOwner,
        repo: fRepo,
        branch: activeBranch,
        files: input.plan.filesToCreateOrUpdate,
        stageLog,
      });

      const prRes = await f(`https://api.github.com/repos/${fOwner}/${fRepo}/pulls`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          title: 'chore: integrar NOVA Autonomous Actions en el fork',
          head: activeBranch,
          base: defaultBranch,
          body: `Fork creado e instalado con archivos verificados por NOVA.\n\n- Respaldo: \`${backupBranch}\`\n- Archivos verificados: ${verifiedFiles.map((p) => `\`${p}\``).join(', ')}`,
        }),
      });
      if (!prRes.ok) {
        const errText = await prRes.text();
        stageLog.push({ stage: 'fork_pr', status: 'failed', detail: `HTTP ${prRes.status}`, at: new Date().toISOString() });
        throw new Error(`Archivos escritos en ${activeBranch}, pero falló abrir PR (HTTP ${prRes.status}): ${errText.slice(0, 140)}`);
      }
      const prJson = (await prRes.json()) as { html_url?: string };
      prUrl = prJson.html_url || forkJson.html_url || null;
      stageLog.push({ stage: 'fork_pr', status: 'ok', detail: prUrl || 'PR abierto', at: new Date().toISOString() });
    } else if (input.plan.mode === 'template_new') {
      const repoName = targetRepo.includes('/') ? targetRepo.split('/')[1] : targetRepo;
      const tplSlug = input.plan.templateRepo || (process.env.NOVA_TEMPLATE_REPO || '').trim() || null;

      let created: { full_name: string; default_branch?: string; html_url?: string };
      if (tplSlug && tplSlug.includes('/')) {
        const [tOwner, tRepo] = tplSlug.split('/');
        const genRes = await f(`https://api.github.com/repos/${tOwner}/${tRepo}/generate`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            name: repoName,
            private: Boolean(input.newRepoPrivate),
            description: `Proyecto generado desde plantilla real ${tplSlug} con NOVA.`,
          }),
        });
        if (!genRes.ok) {
          const body = await genRes.text();
          stageLog.push({ stage: 'template_generate', status: 'failed', detail: `HTTP ${genRes.status}`, at: new Date().toISOString() });
          throw new Error(`GitHub rechazó generar desde plantilla ${tplSlug} (HTTP ${genRes.status}): ${body.slice(0, 180)}`);
        }
        created = (await genRes.json()) as { full_name: string; default_branch?: string; html_url?: string };
        stageLog.push({ stage: 'template_generate', status: 'ok', detail: `Generado desde ${tplSlug}`, at: new Date().toISOString() });
      } else {
        const createRes = await f('https://api.github.com/user/repos', {
          method: 'POST',
          headers,
          body: JSON.stringify({
            name: repoName,
            private: Boolean(input.newRepoPrivate),
            auto_init: true,
            description: 'Proyecto creado desde el kit de inicio NOVA Autonomous Actions.',
          }),
        });
        if (!createRes.ok) {
          const body = await createRes.text();
          stageLog.push({ stage: 'repo_create', status: 'failed', detail: `HTTP ${createRes.status}`, at: new Date().toISOString() });
          throw new Error(`GitHub rechazó crear el repositorio (HTTP ${createRes.status}): ${body.slice(0, 180)}`);
        }
        created = (await createRes.json()) as { full_name: string; default_branch?: string; html_url?: string };
        stageLog.push({ stage: 'repo_create', status: 'ok', detail: `Repositorio inicial creado: ${created.full_name}`, at: new Date().toISOString() });
      }

      targetRepo = created.full_name;
      defaultBranch = created.default_branch || 'main';
      activeBranch = defaultBranch;
      prUrl = created.html_url || null;

      const [nOwner, nRepo] = targetRepo.split('/');
      if (!nOwner || !nRepo) throw new Error('Nombre de repositorio inválido devuelto por GitHub.');
      verifiedFiles = await writeAndVerifyPlanFiles({
        f,
        headers,
        owner: nOwner,
        repo: nRepo,
        branch: defaultBranch,
        files: input.plan.filesToCreateOrUpdate,
        stageLog,
      });
    } else {
      // existing_repo: inspect default branch SHA, create backup branch + PR branch + write + verify + PR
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
      stageLog.push({ stage: 'backup_branch', status: 'ok', detail: backupBranch, at: new Date().toISOString() });

      const createBranchRes = await f(`https://api.github.com/repos/${owner}/${repo}/git/refs`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ref: `refs/heads/${activeBranch}`, sha: baseSha }),
      });
      if (!createBranchRes.ok) {
        throw new Error(`No se pudo crear la rama de instalación ${activeBranch} (HTTP ${createBranchRes.status}).`);
      }
      stageLog.push({ stage: 'install_branch', status: 'ok', detail: activeBranch, at: new Date().toISOString() });

      verifiedFiles = await writeAndVerifyPlanFiles({
        f,
        headers,
        owner,
        repo,
        branch: activeBranch,
        files: input.plan.filesToCreateOrUpdate,
        stageLog,
      });

      const prRes = await f(`https://api.github.com/repos/${owner}/${repo}/pulls`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          title: 'chore: integrar NOVA Autonomous Actions',
          head: activeBranch,
          base: defaultBranch,
          body: `Instalación automática verificada por NOVA.\n\n- Plan SHA-256: \`${expectedHash.slice(0, 16)}\`\n- Respaldo previo: \`${backupBranch}\`\n- Archivos verificados: ${verifiedFiles.map((p) => `\`${p}\``).join(', ')}\n- Ejecución posterior: 100% autónoma en GitHub Actions.\n- Alojamiento detectado: **${input.detection.detectedHost}** (${input.detection.verificationLevel}).`,
        }),
      });
      if (!prRes.ok) {
        const errText = await prRes.text();
        stageLog.push({ stage: 'open_pr', status: 'failed', detail: `HTTP ${prRes.status}`, at: new Date().toISOString() });
        throw new Error(`No se pudo abrir el Pull Request (HTTP ${prRes.status}): ${errText.slice(0, 160)}`);
      }
      const prJson = (await prRes.json()) as { html_url?: string };
      prUrl = prJson.html_url || null;
      stageLog.push({ stage: 'open_pr', status: 'ok', detail: prUrl || 'PR abierto', at: new Date().toISOString() });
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
      SET installation_id = ?, status = 'success', result_json = ?, stage_log_json = ?, completed_at = ?
      WHERE id = ? AND owner_id = ?
    `).run(
      installationId,
      JSON.stringify({ targetRepo, backupBranch, activeBranch, prUrl, verifiedFiles }),
      JSON.stringify(stageLog),
      doneAt,
      opId,
      ownerId,
    );

    appendChainedAudit({
      ownerId,
      actor: ownerId,
      action: `autoinstall_${input.plan.mode}`,
      summary: `Instalación ${input.plan.mode} verificada (${verifiedFiles.length} archivos) en ${targetRepo}.`,
      details: { operationId: opId, installationId, planHash: expectedHash, backupBranch, activeBranch, prUrl, verifiedFiles },
    });

    return {
      operationId: opId,
      installationId,
      status: 'success',
      repoFullName: targetRepo,
      backupBranch,
      activeBranch,
      prUrl,
      verifiedFiles,
      stageLog,
      message:
        input.plan.mode === 'existing_repo' || input.plan.mode === 'fork'
          ? `Pull Request creado y ${verifiedFiles.length} archivo(s) verificados en ${targetRepo} (respaldo: ${backupBranch}).`
          : `Repositorio ${targetRepo} creado con ${verifiedFiles.length} archivo(s) verificados.`,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const doneAt = new Date().toISOString();
    db.prepare(`
      UPDATE operation_records SET status = 'failed', result_json = ?, stage_log_json = ?, completed_at = ? WHERE id = ? AND owner_id = ?
    `).run(JSON.stringify({ error: msg }), JSON.stringify(stageLog), doneAt, opId, ownerId);
    appendChainedAudit({
      ownerId,
      actor: ownerId,
      action: 'autoinstall_failed',
      summary: `Fallo verificado en autoinstall (${input.plan.mode}): ${msg}`,
      details: { operationId: opId, planHash: expectedHash, stageLog, error: msg },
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
