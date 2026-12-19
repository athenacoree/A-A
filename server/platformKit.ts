import crypto from 'node:crypto';
import type { HostingPlatformId } from './autoinstall.ts';
import { buildAutonomousWorkflowYaml } from './autoinstall.ts';

export interface GeneratedConfigFile {
  path: string;
  content: string;
  format: 'yaml' | 'toml' | 'json' | 'dockerfile' | 'text';
  description: string;
  scope: 'code_asset' | 'hosting_config';
  syntaxValid: boolean;
  syntaxError: string | null;
}

export interface PlatformBundle {
  platform: Exclude<HostingPlatformId, 'unknown'>;
  label: string;
  files: GeneratedConfigFile[];
  manualSteps: string[];
  deployLimitation: string;
}

export function validateConfigSyntax(
  content: string,
  format: GeneratedConfigFile['format'],
): { valid: boolean; error: string | null } {
  try {
    if (!content.trim()) return { valid: false, error: 'Contenido vacío.' };
    if (format === 'json') {
      JSON.parse(content);
      return { valid: true, error: null };
    }
    if (format === 'yaml') {
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (!line.trim() || line.trim().startsWith('#')) continue;
        if (/^\t/.test(line)) {
          return { valid: false, error: `Línea ${i + 1}: YAML no permite tabulaciones de sangría.` };
        }
      }
      return { valid: true, error: null };
    }
    if (format === 'toml') {
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        if (trimmed.startsWith('[')) {
          if (!/^\[{1,2}[A-Za-z0-9_.\-"]+\]{1,2}$/.test(trimmed)) {
            return { valid: false, error: `Línea ${i + 1}: cabecera TOML inválida.` };
          }
        }
      }
      return { valid: true, error: null };
    }
    if (format === 'dockerfile') {
      if (!/^\s*FROM\s+\S+/im.test(content)) {
        return { valid: false, error: 'Dockerfile debe contener una instrucción FROM.' };
      }
      return { valid: true, error: null };
    }
    return { valid: true, error: null };
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function mkFile(
  path: string,
  content: string,
  format: GeneratedConfigFile['format'],
  description: string,
  scope: GeneratedConfigFile['scope'],
): GeneratedConfigFile {
  const check = validateConfigSyntax(content, format);
  return {
    path,
    content,
    format,
    description,
    scope,
    syntaxValid: check.valid,
    syntaxError: check.error,
  };
}

export function generatePlatformBundle(
  platform: Exclude<HostingPlatformId, 'unknown'>,
  options: { projectName?: string; repoName?: string; stack?: 'static_html' | 'vite_react' | 'nextjs' | 'node_express' | 'python' | 'go' | 'rust' | 'unknown' } = {},
): PlatformBundle {
  const stack = options.stack || 'vite_react';
  const safeName = (options.projectName || 'nova-app').toLowerCase().replace(/[^a-z0-9-_]/g, '-');
  const distDir = stack === 'static_html' ? '.' : 'dist';

  switch (platform) {
    case 'github_pages':
      return {
        platform,
        label: 'GitHub Pages',
        files: [
          mkFile(
            '.github/workflows/deploy-pages.yml',
            buildAutonomousWorkflowYaml({ stack, host: 'github_pages', optimizeLevel: 'safe' }),
            'yaml',
            'Workflow autónomo de compilación, auditoría y publicación en GitHub Pages.',
            'hosting_config',
          ),
          mkFile(
            'vite.portal.base.note.txt',
            'Configura base: "/<tu-repo>/" en tu build de Vite si publicas bajo github.io/<tu-repo>/.\n',
            'text',
            'Nota de ruta base relativa para GitHub Pages.',
            'code_asset',
          ),
        ],
        manualSteps: [
          'Abre Settings → Pages en tu repositorio de GitHub.',
          'En Source selecciona "GitHub Actions".',
          'Haz push a main o mergea el Pull Request de NOVA.',
        ],
        deployLimitation: 'La activación inicial de Source=GitHub Actions puede requerir un clic en Settings.',
      };

    case 'github_actions':
      return {
        platform,
        label: 'GitHub Actions',
        files: [
          mkFile(
            '.github/workflows/nova-autonomous.yml',
            buildAutonomousWorkflowYaml({ stack, host: 'github_actions', optimizeLevel: 'safe' }),
            'yaml',
            'Workflow autónomo de auditoría y optimización segura en runners propios.',
            'code_asset',
          ),
        ],
        manualSteps: [
          'Asegura que el permiso "workflow" esté concedido o pega el archivo en .github/workflows/.',
          'Verifica el resultado en la pestaña Actions tras hacer push.',
        ],
        deployLimitation: 'Ejecutor CI autónomo: no realiza despliegue externo si no defines un proveedor.',
      };

    case 'render':
      return {
        platform,
        label: 'Render',
        files: [
          mkFile(
            'render.yaml',
            `services:
  - type: web
    name: ${safeName}
    runtime: node
    plan: free
    buildCommand: npm ci && npm run build
    startCommand: npm start
    healthCheckPath: /api/overview
    envVars:
      - key: NODE_ENV
        value: production
      - key: NOVA_ADMIN_PASSCODE
        sync: false
      - key: NOVA_ENCRYPTION_KEY
        generateValue: true
`,
            'yaml',
            'Blueprint oficial de Render con healthcheck y clave de cifrado generada por Render.',
            'hosting_config',
          ),
          mkFile(
            'Dockerfile',
            `FROM node:22-slim
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
RUN npm run build
ENV NODE_ENV=production
EXPOSE 3000
CMD ["node", "server.ts"]
`,
            'dockerfile',
            'Imagen Docker reproducible compatible con Render y VPS propios.',
            'hosting_config',
          ),
        ],
        manualSteps: [
          'Haz push de render.yaml a tu repositorio en GitHub.',
          'Abre Render → New → Blueprint y selecciona tu repositorio.',
          'Define NOVA_ADMIN_PASSCODE en Environment antes de compartir la URL.',
        ],
        deployLimitation: 'NOVA no despliega directamente en Render sin tu vinculación en su panel o token API opcional.',
      };

    case 'docker':
      return {
        platform,
        label: 'Docker (Servidor propio)',
        files: [
          mkFile(
            'Dockerfile',
            `FROM node:22-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends python3 g++ openssl imagemagick && rm -rf /var/lib/apt/lists/*
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build
ENV NODE_ENV=production
ENV PORT=3000
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch('http://127.0.0.1:3000/api/overview').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server.ts"]
`,
            'dockerfile',
            'Dockerfile completo con Python 3, g++, OpenSSL, ImageMagick y healthcheck.',
            'hosting_config',
          ),
          mkFile(
            'docker-compose.yml',
            `services:
  nova:
    build: .
    restart: unless-stopped
    ports:
      - "3000:3000"
    environment:
      - NODE_ENV=production
      - PORT=3000
      - NOVA_ADMIN_PASSCODE=\${NOVA_ADMIN_PASSCODE}
      - NOVA_ENCRYPTION_KEY=\${NOVA_ENCRYPTION_KEY}
    volumes:
      - nova_data:/app/.nova-data
volumes:
  nova_data:
`,
            'yaml',
            'Orquestación Docker Compose con volumen persistente para SQLite.',
            'hosting_config',
          ),
          mkFile(
            '.dockerignore',
            'node_modules\n.git\n.nova-data\n.env\n',
            'text',
            'Excluye secretos y temporales de la imagen Docker.',
            'code_asset',
          ),
        ],
        manualSteps: [
          'Copia los archivos a tu servidor VPS.',
          'Define NOVA_ADMIN_PASSCODE y NOVA_ENCRYPTION_KEY en un .env privado.',
          'Ejecuta: docker compose up -d --build y configura TLS (Caddy o Nginx).',
        ],
        deployLimitation: 'Requiere acceso SSH o registro de contenedores propio; NOVA no despliega vía SSH.',
      };

    case 'netlify':
      return {
        platform,
        label: 'Netlify',
        files: [
          mkFile(
            'netlify.toml',
            `[build]
  command = "npm run build"
  publish = "${distDir}"

[[headers]]
  for = "/*"
  [headers.values]
    X-Content-Type-Options = "nosniff"
    X-Frame-Options = "SAMEORIGIN"
    Referrer-Policy = "no-referrer"

[[headers]]
  for = "/assets/*"
  [headers.values]
    Cache-Control = "public, max-age=31536000, immutable"
`,
            'toml',
            'Configuración de build, cabeceras de seguridad y caché inmutable para Netlify.',
            'hosting_config',
          ),
        ],
        manualSteps: [
          'Inicia sesión en Netlify → Add new site → Import an existing project.',
          'Selecciona tu repositorio y confirma la configuración detectada desde netlify.toml.',
        ],
        deployLimitation: 'Sin token personal opcional de Netlify, el despliegue inicial se confirma en el panel de Netlify.',
      };

    case 'vercel':
      return {
        platform,
        label: 'Vercel',
        files: [
          mkFile(
            'vercel.json',
            JSON.stringify(
              {
                buildCommand: stack === 'static_html' ? '' : 'npm run build',
                outputDirectory: distDir,
                headers: [
                  {
                    source: '/(.*)',
                    headers: [
                      { key: 'X-Content-Type-Options', value: 'nosniff' },
                      { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
                      { key: 'Referrer-Policy', value: 'no-referrer' },
                    ],
                  },
                  {
                    source: '/assets/(.*)',
                    headers: [
                      { key: 'Cache-Control', value: 'public, max-age=31536000, immutable' },
                    ],
                  },
                ],
              },
              null,
              2,
            ),
            'json',
            'Configuración de build y cabeceras HTTP de seguridad y caché para Vercel.',
            'hosting_config',
          ),
        ],
        manualSteps: [
          'Importa tu repositorio desde el dashboard de Vercel.',
          'Vercel aplicará vercel.json automáticamente en cada despliegue.',
        ],
        deployLimitation: 'Sin token opcional de Vercel, la vinculación inicial ocurre en el panel de Vercel.',
      };

    case 'gitlab_ci':
      return {
        platform,
        label: 'GitLab CI/CD',
        files: [
          mkFile(
            '.gitlab-ci.yml',
            `stages:
  - build
  - audit

build_site:
  stage: build
  image: node:22
  script:
    - if [ -f package-lock.json ]; then npm ci; else npm install; fi
    - npm run build
  artifacts:
    paths:
      - ${distDir}

nova_audit:
  stage: audit
  image: alpine:3.20
  script:
    - echo "NOVA audit report generated at $(date -u)" > nova-audit-report.txt
    - find ${distDir} -type f -exec ls -lh {} + >> nova-audit-report.txt || true
  artifacts:
    paths:
      - nova-audit-report.txt
`,
            'yaml',
            'Pipeline GitLab CI/CD de compilación y auditoría autónoma.',
            'hosting_config',
          ),
        ],
        manualSteps: [
          'Incluye .gitlab-ci.yml en la raíz de tu proyecto en GitLab.',
          'Verifica que exista un GitLab Runner activo para ejecutar los jobs.',
        ],
        deployLimitation: 'Requiere runner activo en GitLab y autorización GitLab si el repo no reside en GitHub.',
      };

    case 'cloudflare_pages':
      return {
        platform,
        label: 'Cloudflare Pages',
        files: [
          mkFile(
            'wrangler.toml',
            `name = "${safeName}"
pages_build_output_dir = "${distDir}"
compatibility_date = "2026-01-01"
`,
            'toml',
            'Configuración de Wrangler para Cloudflare Pages.',
            'hosting_config',
          ),
          mkFile(
            '_headers',
            `/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Referrer-Policy: no-referrer

/assets/*
  Cache-Control: public, max-age=31536000, immutable
`,
            'text',
            'Cabeceras de seguridad y caché de borde para Cloudflare Pages.',
            'hosting_config',
          ),
        ],
        manualSteps: [
          'En Cloudflare Dashboard → Workers & Pages, conecta tu repositorio Git.',
          'Opcionalmente añade CLOUDFLARE_API_TOKEN y CLOUDFLARE_ACCOUNT_ID en GitHub Secrets para publicar con Wrangler.',
        ],
        deployLimitation: 'Sin Secrets de Cloudflare en tu repo, la vinculación inicial se realiza desde Cloudflare Dashboard.',
      };
  }
}

export function generateAllPlatformBundles(options: { projectName?: string; stack?: 'static_html' | 'vite_react' | 'nextjs' | 'node_express' | 'python' | 'go' | 'rust' | 'unknown' } = {}): PlatformBundle[] {
  const platforms: Array<Exclude<HostingPlatformId, 'unknown'>> = [
    'github_pages',
    'github_actions',
    'render',
    'docker',
    'netlify',
    'vercel',
    'gitlab_ci',
    'cloudflare_pages',
  ];
  return platforms.map((p) => generatePlatformBundle(p, options));
}

// ---------------------------------------------------------------------------
// Selective Per-Unit Optimization Engine (Rollback ONLY failing unit!)
// ---------------------------------------------------------------------------

export interface OptimizationUnit {
  id: string;
  label: string;
  originalContent: string;
  transform: (content: string) => string;
  validate: (transformed: string) => { ok: boolean; error?: string };
}

export interface SelectiveOptimizationResult {
  batchId: string;
  appliedUnits: Array<{ id: string; label: string; originalBytes: number; newBytes: number; content: string }>;
  revertedUnits: Array<{ id: string; label: string; reason: string; restoredContent: string }>;
  overallPassed: boolean;
}

export function runSelectiveOptimizationBatch(units: OptimizationUnit[]): SelectiveOptimizationResult {
  const batchId = `optbatch_${crypto.randomUUID().slice(0, 8)}`;
  const appliedUnits: SelectiveOptimizationResult['appliedUnits'] = [];
  const revertedUnits: SelectiveOptimizationResult['revertedUnits'] = [];

  for (const unit of units) {
    const backup = unit.originalContent;
    try {
      const transformed = unit.transform(unit.originalContent);
      const validation = unit.validate(transformed);
      if (!validation.ok) {
        // Selective rollback: ONLY this unit reverts to its exact original backup
        revertedUnits.push({
          id: unit.id,
          label: unit.label,
          reason: validation.error || 'Validación funcional fallida; cambio revertido.',
          restoredContent: backup,
        });
        continue;
      }
      appliedUnits.push({
        id: unit.id,
        label: unit.label,
        originalBytes: Buffer.byteLength(backup, 'utf8'),
        newBytes: Buffer.byteLength(transformed, 'utf8'),
        content: transformed,
      });
    } catch (err) {
      revertedUnits.push({
        id: unit.id,
        label: unit.label,
        reason: err instanceof Error ? err.message : String(err),
        restoredContent: backup,
      });
    }
  }

  return {
    batchId,
    appliedUnits,
    revertedUnits,
    overallPassed: revertedUnits.length === 0,
  };
}
