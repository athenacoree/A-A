import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Check,
  ChevronDown,
  Copy,
  Download,
  ExternalLink,
  Globe,
  Layers,
  Lock,
  Maximize2,
  Menu,
  Moon,
  ShieldCheck,
  Sparkles,
  Sun,
  X,
  Zap,
} from 'lucide-react';

type OptLevel = 'analyze' | 'safe' | 'advanced';
type StackOption = 'static-html' | 'vite-react' | 'node-express' | 'python';
type PlatformFilter = 'all' | 'pr-install' | 'api-verify' | 'manual';

interface PlatformRow {
  id: string;
  name: string;
  category: 'ci' | 'static' | 'container';
  detect: string;
  generate: string;
  install: string;
  deploy: string;
  verify: string;
  supportsPrInstall: boolean;
  supportsApiVerify: boolean;
  supportsAutoDeploy: boolean;
  manualNote: string;
  fileName: string;
  snippet: string;
}

interface NavItem {
  id: string;
  label: string;
}

interface RippleItem {
  id: number;
  x: number;
  y: number;
  size: number;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'inicio', label: 'Inicio' },
  { id: 'instalar', label: 'Instalar' },
  { id: 'probar', label: 'Probar' },
  { id: 'plataformas', label: 'Plataformas' },
  { id: 'guias', label: 'Guías' },
];

const PLATFORMS: PlatformRow[] = [
  {
    id: 'github-pages',
    name: 'GitHub Pages',
    category: 'static',
    detect: 'API Pages + archivos',
    generate: 'Sí (workflow Pages)',
    install: 'Sí (vía PR o commit)',
    deploy: 'En Actions del usuario',
    verify: 'API estado Pages',
    supportsPrInstall: true,
    supportsApiVerify: true,
    supportsAutoDeploy: true,
    manualNote: 'Activa Settings → Pages → GitHub Actions en tu repositorio.',
    fileName: '.github/workflows/aia-pages.yml',
    snippet: `name: A!!A GitHub Pages
on:
  push:
    branches: [main]
permissions:
  contents: read
  pages: write
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - run: npm ci --legacy-peer-deps && npm run build
      - uses: actions/upload-pages-artifact@v3
        with:
          path: ./dist
  deploy:
    needs: build
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: \${{ steps.deployment.outputs.page_url }}
    steps:
      - id: deployment
        uses: actions/deploy-pages@v4`,
  },
  {
    id: 'github-actions',
    name: 'GitHub Actions',
    category: 'ci',
    detect: 'Workflows existentes',
    generate: 'Sí (CI autónomo)',
    install: 'Sí (rama respaldo + PR)',
    deploy: 'No aplica (ejecuta CI)',
    verify: 'Check runs de GitHub',
    supportsPrInstall: true,
    supportsApiVerify: true,
    supportsAutoDeploy: false,
    manualNote: 'Requiere permiso de workflows si se instala automáticamente.',
    fileName: '.github/workflows/aia-ci.yml',
    snippet: `name: A!!A Autonomous Check
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - run: npm ci --legacy-peer-deps
      - run: npm run build
      - run: npm test`,
  },
  {
    id: 'render',
    name: 'Render',
    category: 'container',
    detect: 'Config / API con token',
    generate: 'Sí (render.yaml)',
    install: 'Sí (vía PR)',
    deploy: 'Requiere cuenta Render',
    verify: 'Health endpoint / API',
    supportsPrInstall: true,
    supportsApiVerify: true,
    supportsAutoDeploy: false,
    manualNote: 'Conecta el repositorio en Render y define las variables de entorno.',
    fileName: 'render.yaml',
    snippet: `services:
  - type: web
    name: aia-app
    runtime: node
    plan: free
    buildCommand: npm ci && npm run build
    startCommand: npm start
    healthCheckPath: /api/overview
    envVars:
      - key: NODE_ENV
        value: production`,
  },
  {
    id: 'docker',
    name: 'Docker',
    category: 'container',
    detect: 'Dockerfile / Compose',
    generate: 'Sí (Dockerfile)',
    install: 'Sí (vía PR)',
    deploy: 'Host propio / registro',
    verify: 'Build + healthcheck',
    supportsPrInstall: true,
    supportsApiVerify: false,
    supportsAutoDeploy: false,
    manualNote: 'Construye y publica la imagen en tu registro o servidor privado.',
    fileName: 'Dockerfile',
    snippet: `FROM node:22-slim AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /app ./
EXPOSE 3000
CMD ["npm", "start"]`,
  },
  {
    id: 'netlify',
    name: 'Netlify',
    category: 'static',
    detect: 'netlify.toml / API',
    generate: 'Sí (netlify.toml)',
    install: 'Sí (vía PR)',
    deploy: 'Requiere cuenta Netlify',
    verify: 'API con token',
    supportsPrInstall: true,
    supportsApiVerify: true,
    supportsAutoDeploy: false,
    manualNote: 'Autoriza el repositorio en Netlify o agrega NETLIFY_AUTH_TOKEN.',
    fileName: 'netlify.toml',
    snippet: `[build]
  command = "npm ci && npm run build"
  publish = "dist"

[[headers]]
  for = "/assets/*"
  [headers.values]
    Cache-Control = "public, max-age=31536000, immutable"`,
  },
  {
    id: 'vercel',
    name: 'Vercel',
    category: 'static',
    detect: 'vercel.json / API',
    generate: 'Sí (vercel.json)',
    install: 'Sí (vía PR)',
    deploy: 'Requiere cuenta Vercel',
    verify: 'API con token',
    supportsPrInstall: true,
    supportsApiVerify: true,
    supportsAutoDeploy: false,
    manualNote: 'Conecta el repo en Vercel o configura VERCEL_TOKEN en CI.',
    fileName: 'vercel.json',
    snippet: `{
  "buildCommand": "npm run build",
  "outputDirectory": "dist",
  "headers": [
    {
      "source": "/assets/(.*)",
      "headers": [
        { "key": "Cache-Control", "value": "public, max-age=31536000, immutable" }
      ]
    }
  ]
}`,
  },
  {
    id: 'gitlab-ci',
    name: 'GitLab CI/CD',
    category: 'ci',
    detect: '.gitlab-ci.yml',
    generate: 'Sí (.gitlab-ci.yml)',
    install: 'Manual / espejo GitLab',
    deploy: 'En runners de GitLab',
    verify: 'Estado pipeline GitLab',
    supportsPrInstall: false,
    supportsApiVerify: true,
    supportsAutoDeploy: true,
    manualNote: 'Copia el archivo en tu proyecto GitLab y activa los runners.',
    fileName: '.gitlab-ci.yml',
    snippet: `stages:
  - verify
  - build

verify_and_build:
  image: node:22-slim
  stage: build
  script:
    - npm ci
    - npm run build
  artifacts:
    paths:
      - dist/`,
  },
  {
    id: 'cloudflare-pages',
    name: 'Cloudflare Pages',
    category: 'static',
    detect: 'wrangler.toml / headers',
    generate: 'Sí (wrangler + headers)',
    install: 'Sí (vía PR)',
    deploy: 'Requiere cuenta Cloudflare',
    verify: 'API con token',
    supportsPrInstall: true,
    supportsApiVerify: true,
    supportsAutoDeploy: false,
    manualNote: 'Conecta el repositorio en Cloudflare Pages o usa Wrangler CLI.',
    fileName: 'wrangler.toml',
    snippet: `name = "aia-static-site"
compatibility_date = "2025-01-01"
pages_build_output_dir = "dist"`,
  },
];

const GUIDE_STEPS = [
  {
    num: '01',
    title: 'Elige tu nivel de automatización',
    summary: 'Solo lectura, cambios seguros con respaldo o revisión avanzada.',
    detail:
      'Usa Analizar para inspeccionar sin modificar el código, Seguro para mantener respaldos automáticos y verificaciones reversibles, o Avanzado cuando necesites propuestas con revisión manual obligatoria.',
    target: '#instalar',
    cta: 'Configurar nivel',
    icon: ShieldCheck,
  },
  {
    num: '02',
    title: 'Instala directamente en tu repositorio',
    summary: 'Flujo autónomo en GitHub Actions sin depender de terceros.',
    detail:
      'Descarga el archivo YAML generado localmente o utiliza A!!A Studio (Autoinstall GitHub) para crear una rama de respaldo y abrir un Pull Request con permisos mínimos y verificables.',
    target: '#plataformas',
    cta: 'Explorar kits',
    icon: Layers,
  },
  {
    num: '03',
    title: 'Audita y verifica con evidencia real',
    summary: 'Separa claramente mediciones reales de estimaciones.',
    detail:
      'A!!A distingue alojamiento verificado, probable y desconocido. Cada auditoría externa informa bytes medidos, subrecursos analizados, omitidos y fallidos sin fabricar métricas.',
    target: '#probar',
    cta: 'Conectar auditoría',
    icon: Activity,
  },
];

function buildWorkflowYaml(level: OptLevel, stack: StackOption, branch: string): string {
  const safeBranch = branch.trim().replace(/[^a-zA-Z0-9._/-]/g, '') || 'main';
  const buildStep =
    stack === 'python'
      ? `      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.12'\n      - run: python3 -m py_compile $(git ls-files '*.py' || true)`
      : stack === 'static-html'
        ? `      - name: Verificar archivos estáticos\n        run: test -f index.html && echo "index.html OK" || ls -la`
        : `      - uses: actions/setup-node@v4\n        with:\n          node-version: '22'\n      - run: npm ci --legacy-peer-deps\n      - run: npm run build`;

  const modeComment =
    level === 'analyze'
      ? 'Solo lectura: audita sin modificar archivos ni abrir Pull Requests.'
      : level === 'safe'
        ? 'Nivel seguro: conserva originales, verifica build y prepara optimizaciones reversibles.'
        : 'Nivel avanzado: requiere revisión explícita antes de fusionar cambios.';

  return `# Generado por A!!A Portal — Ejecución autónoma en tus propios GitHub Actions
# ${modeComment}
name: A!!A Autonomous (${level})

on:
  push:
    branches: ["${safeBranch}"]
  pull_request:
    branches: ["${safeBranch}"]
  workflow_dispatch:

permissions:
  contents: ${level === 'analyze' ? 'read' : 'write'}

jobs:
  aia:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
${buildStep}
      - name: Reporte determinista A!!A
        run: |
          echo "AIA_LEVEL=${level}"
          echo "AIA_STACK=${stack}"
          echo "Origin: GitHub Actions del propietario (sin dependencia de servidor central)"
          du -sh . --exclude=.git 2>/dev/null || true
`;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/** Tactile button/link wrapper with spring press and pointer ripple */
function TouchRipple({ ripples }: { ripples: RippleItem[] }) {
  return (
    <>
      {ripples.map((r) => (
        <span
          key={r.id}
          className="touch-ripple"
          style={{
            left: r.x,
            top: r.y,
            width: r.size,
            height: r.size,
          }}
        />
      ))}
    </>
  );
}

function useRipple() {
  const [ripples, setRipples] = useState<RippleItem[]>([]);
  const idRef = useRef(0);

  const trigger = (e: React.PointerEvent<HTMLElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const size = Math.max(rect.width, rect.height);
    const id = ++idRef.current;
    const item: RippleItem = {
      id,
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
      size,
    };
    setRipples((prev) => [...prev.slice(-3), item]);
    window.setTimeout(() => {
      setRipples((prev) => prev.filter((r) => r.id !== id));
    }, 540);
  };

  return { ripples, trigger };
}

/** Real SVG Donut widget visualizing actual platform capabilities across PLATFORMS */
function CapabilityDonut({
  selectedSlice,
  onSelectSlice,
}: {
  selectedSlice: 'pr' | 'api' | 'auto' | 'all';
  onSelectSlice: (slice: 'pr' | 'api' | 'auto' | 'all') => void;
}) {
  const stats = useMemo(() => {
    const total = PLATFORMS.length;
    const prCount = PLATFORMS.filter((p) => p.supportsPrInstall).length;
    const apiCount = PLATFORMS.filter((p) => p.supportsApiVerify).length;
    const autoCount = PLATFORMS.filter((p) => p.supportsAutoDeploy).length;
    return { total, prCount, apiCount, autoCount };
  }, []);

  const radius = 44;
  const circumference = 2 * Math.PI * radius;

  const segments = [
    {
      id: 'pr' as const,
      label: 'Instalar vía PR',
      count: stats.prCount,
      color: '#3B82F6',
      ringR: 48,
    },
    {
      id: 'api' as const,
      label: 'Verificable vía API',
      count: stats.apiCount,
      color: '#10B981',
      ringR: 38,
    },
    {
      id: 'auto' as const,
      label: 'Ejecución autónoma',
      count: stats.autoCount,
      color: '#6366F1',
      ringR: 28,
    },
  ];

  const activeMetric =
    selectedSlice === 'all'
      ? { value: stats.total, label: 'Plataformas' }
      : {
          value: segments.find((s) => s.id === selectedSlice)?.count ?? stats.total,
          label: segments.find((s) => s.id === selectedSlice)?.label ?? 'Total',
        };

  return (
    <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-center">
      <div className="relative h-32 w-32 shrink-0">
        <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90" role="img" aria-label="Cobertura real de las 8 plataformas">
          {segments.map((seg) => {
            const c = 2 * Math.PI * seg.ringR;
            const pct = seg.count / stats.total;
            const active = selectedSlice === 'all' || selectedSlice === seg.id;
            return (
              <g key={seg.id} className="cursor-pointer" onClick={() => onSelectSlice(selectedSlice === seg.id ? 'all' : seg.id)}>
                <circle
                  cx="60"
                  cy="60"
                  r={seg.ringR}
                  fill="none"
                  stroke="currentColor"
                  className="text-slate-300/60 dark:text-slate-700/60"
                  strokeWidth="7"
                />
                <circle
                  cx="60"
                  cy="60"
                  r={seg.ringR}
                  fill="none"
                  stroke={seg.color}
                  strokeWidth="7"
                  strokeLinecap="round"
                  strokeDasharray={c}
                  strokeDashoffset={c * (1 - pct)}
                  style={{
                    opacity: active ? 1 : 0.28,
                    transition: 'stroke-dashoffset 550ms cubic-bezier(0.22, 1, 0.36, 1), opacity 220ms ease',
                  }}
                />
              </g>
            );
          })}
        </svg>
        <button
          type="button"
          onClick={() => onSelectSlice('all')}
          className="absolute inset-0 flex flex-col items-center justify-center text-center focus:outline-none"
          aria-label="Restablecer filtro de anillo"
        >
          <span className="font-display text-2xl font-bold leading-none text-slate-900 dark:text-white tabular-nums">
            {activeMetric.value}
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">/{stats.total}</span>
          </span>
        </button>
      </div>

      <div className="w-full space-y-2">
        {segments.map((seg) => {
          const active = selectedSlice === seg.id;
          return (
            <button
              key={seg.id}
              type="button"
              onClick={() => onSelectSlice(active ? 'all' : seg.id)}
              className={`touch-surface flex w-full items-center justify-between rounded-xl border px-3 py-2 text-left text-xs transition ${
                active
                  ? 'border-blue-500/50 bg-blue-500/12 text-slate-900 dark:text-white'
                  : 'border-white/50 bg-white/40 text-slate-700 hover:bg-white/70 dark:border-slate-700/60 dark:bg-slate-900/40 dark:text-slate-300 dark:hover:bg-slate-800/60'
              }`}
            >
              <span className="flex items-center gap-2 font-medium">
                <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: seg.color }} />
                {seg.label}
              </span>
              <span className="font-mono font-semibold tabular-nums">
                {seg.count}/{stats.total}
              </span>
            </button>
          );
        })}
        <p className="sr-only">{Math.round(circumference)}</p>
      </div>
    </div>
  );
}

/** Real SVG Pipeline Diagram reflecting live generator state */
function WorkflowFlowWidget({ level, stack, branch }: { level: OptLevel; stack: StackOption; branch: string }) {
  const safeBranch = branch.trim() || 'main';
  const permission = level === 'analyze' ? 'read' : 'write';
  const stackLabel =
    stack === 'vite-react'
      ? 'Vite/React'
      : stack === 'node-express'
        ? 'Node/Express'
        : stack === 'static-html'
          ? 'HTML'
          : 'Python 3';

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between text-xs">
        <span className="font-semibold text-slate-800 dark:text-slate-100">Flujo autónomo activo</span>
        <span className="font-mono text-[11px] text-blue-700 dark:text-blue-300">
          contents: {permission}
        </span>
      </div>
      <svg viewBox="0 0 360 88" className="h-auto w-full" role="img" aria-label="Diagrama de ejecución en GitHub Actions">
        <defs>
          <linearGradient id="aia-flow-grad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#3B82F6" />
            <stop offset="50%" stopColor="#6366F1" />
            <stop offset="100%" stopColor="#10B981" />
          </linearGradient>
        </defs>
        <line x1="68" y1="36" x2="292" y2="36" stroke="url(#aia-flow-grad)" strokeWidth="2.5" strokeOpacity="0.35" />
        <line x1="68" y1="36" x2="292" y2="36" stroke="url(#aia-flow-grad)" strokeWidth="2.5" className="svg-dash-flow" />

        <g transform="translate(18, 12)">
          <rect width="84" height="48" rx="14" className="fill-white/85 stroke-slate-300 dark:fill-slate-900/90 dark:stroke-slate-700" strokeWidth="1" />
          <text x="42" y="21" textAnchor="middle" className="fill-slate-900 dark:fill-white text-[10px] font-bold">
            Rama
          </text>
          <text x="42" y="36" textAnchor="middle" className="fill-blue-600 dark:fill-blue-400 font-mono text-[9.5px]">
            {safeBranch.slice(0, 11)}
          </text>
        </g>

        <g transform="translate(138, 12)">
          <rect width="84" height="48" rx="14" className="fill-blue-600/12 stroke-blue-500/60 dark:fill-blue-500/18 dark:stroke-blue-400/50" strokeWidth="1.2" />
          <text x="42" y="21" textAnchor="middle" className="fill-slate-900 dark:fill-white text-[10px] font-bold">
            Actions
          </text>
          <text x="42" y="36" textAnchor="middle" className="fill-slate-600 dark:fill-slate-300 font-mono text-[9.5px]">
            {stackLabel}
          </text>
        </g>

        <g transform="translate(258, 12)">
          <rect width="84" height="48" rx="14" className="fill-emerald-500/12 stroke-emerald-500/55 dark:fill-emerald-500/18 dark:stroke-emerald-400/45" strokeWidth="1.2" />
          <text x="42" y="21" textAnchor="middle" className="fill-slate-900 dark:fill-white text-[10px] font-bold">
            {level === 'analyze' ? 'Auditoría' : level === 'safe' ? 'Respaldo' : 'Revisión'}
          </text>
          <text x="42" y="36" textAnchor="middle" className="fill-emerald-700 dark:fill-emerald-300 font-mono text-[9.5px]">
            {permission}
          </text>
        </g>

        <text x="180" y="78" textAnchor="middle" className="fill-slate-500 dark:fill-slate-400 text-[9.5px]">
          Se ejecuta en tus propios runners sin enviar secretos al navegador
        </text>
      </svg>
    </div>
  );
}

/** Real SVG chart for live measured audit results */
function AuditVisualBreakdown({
  totalBytes,
  potentialSavingsBytes,
  analyzedCount,
  skippedCount,
  failedCount,
}: {
  totalBytes: number;
  potentialSavingsBytes: number;
  analyzedCount: number;
  skippedCount: number;
  failedCount: number;
}) {
  const safeTotal = Math.max(totalBytes, 1);
  const savedRatio = Math.min(100, Math.round((potentialSavingsBytes / safeTotal) * 100));
  const totalResources = Math.max(analyzedCount + skippedCount + failedCount, 1);
  const analyzedPct = (analyzedCount / totalResources) * 100;
  const skippedPct = (skippedCount / totalResources) * 100;
  const failedPct = (failedCount / totalResources) * 100;

  return (
    <div className="grid gap-4 md:grid-cols-2">
      <div className="rounded-2xl border border-white/50 bg-white/45 p-4 dark:border-slate-700/60 dark:bg-slate-900/45">
        <div className="flex items-center justify-between text-xs">
          <span className="font-semibold text-slate-800 dark:text-slate-100">Peso HTML y ahorro medido</span>
          <span className="font-mono text-emerald-700 dark:text-emerald-300 tabular-nums">-{savedRatio}%</span>
        </div>
        <div className="mt-3 space-y-2.5 text-[11px]">
          <div>
            <div className="mb-1 flex justify-between text-slate-600 dark:text-slate-300">
              <span>Total medido</span>
              <span className="font-mono tabular-nums">{formatBytes(totalBytes)}</span>
            </div>
            <div className="h-2.5 overflow-hidden rounded-full bg-slate-200/80 dark:bg-slate-800">
              <div className="h-full w-full rounded-full bg-blue-500" />
            </div>
          </div>
          <div>
            <div className="mb-1 flex justify-between text-slate-600 dark:text-slate-300">
              <span>Optimizado estimado en HTML</span>
              <span className="font-mono tabular-nums">{formatBytes(Math.max(totalBytes - potentialSavingsBytes, 0))}</span>
            </div>
            <div className="h-2.5 overflow-hidden rounded-full bg-slate-200/80 dark:bg-slate-800">
              <div
                className="h-full rounded-full bg-emerald-500 transition-all duration-500"
                style={{ width: `${Math.max(100 - savedRatio, 2)}%` }}
              />
            </div>
          </div>
        </div>
      </div>

      <div className="rounded-2xl border border-white/50 bg-white/45 p-4 dark:border-slate-700/60 dark:bg-slate-900/45">
        <div className="flex items-center justify-between text-xs">
          <span className="font-semibold text-slate-800 dark:text-slate-100">Estado de subrecursos</span>
          <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
            {analyzedCount + skippedCount + failedCount} total
          </span>
        </div>
        <div className="mt-4 flex h-3 overflow-hidden rounded-full bg-slate-200/80 dark:bg-slate-800">
          {analyzedPct > 0 && <div className="h-full bg-emerald-500" style={{ width: `${analyzedPct}%` }} />}
          {skippedPct > 0 && <div className="h-full bg-amber-400" style={{ width: `${skippedPct}%` }} />}
          {failedPct > 0 && <div className="h-full bg-rose-500" style={{ width: `${failedPct}%` }} />}
        </div>
        <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-600 dark:text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
            Analizados: <strong className="font-mono tabular-nums">{analyzedCount}</strong>
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-400" />
            Omitidos: <strong className="font-mono tabular-nums">{skippedCount}</strong>
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-rose-500" />
            Fallidos: <strong className="font-mono tabular-nums">{failedCount}</strong>
          </span>
        </div>
      </div>
    </div>
  );
}

export default function PortalApp() {
  const [dark, setDark] = useState(true);
  const [scrolled, setScrolled] = useState(false);
  const [activeNav, setActiveNav] = useState('inicio');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [level, setLevel] = useState<OptLevel>('safe');
  const [stack, setStack] = useState<StackOption>('vite-react');
  const [branch, setBranch] = useState('main');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [selectedPlatform, setSelectedPlatform] = useState<string>('github-pages');
  const [platformFilter, setPlatformFilter] = useState<PlatformFilter>('all');
  const [donutSlice, setDonutSlice] = useState<'pr' | 'api' | 'auto' | 'all'>('all');

  // Expandable floating panels & drawers
  const [drawerPlatform, setDrawerPlatform] = useState<PlatformRow | null>(null);
  const [workflowExpanded, setWorkflowExpanded] = useState(false);
  const [expandedGuide, setExpandedGuide] = useState<string>('01');
  const [widgetExpanded, setWidgetExpanded] = useState<boolean>(false);
  const [creatorOpen, setCreatorOpen] = useState<boolean>(false);

  // Sliding notch indicator refs
  const navTrackRef = useRef<HTMLDivElement | null>(null);
  const navBtnRefs = useRef<Record<string, HTMLAnchorElement | null>>({});
  const [indicator, setIndicator] = useState({ left: 0, width: 0, visible: false });

  // Tactile ripple hooks for key interactive actions
  const ctaRipple = useRipple();
  const navRipple = useRipple();

  // Optional live backend connection for external static URL audit
  const [studioServerUrl, setStudioServerUrl] = useState('');
  const [auditUrl, setAuditUrl] = useState('');
  const [auditBusy, setAuditBusy] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<{
    finalUrl: string;
    totalBytes: number;
    potentialSavingsBytes: number;
    warnings: string[];
    downloadUrl?: string;
    hostingEvidence: string;
    detectedHost: string;
    optimizationScopeNote: string;
    analyzedCount: number;
    skippedCount: number;
    failedCount: number;
  } | null>(null);

  const workflowYaml = useMemo(() => buildWorkflowYaml(level, stack, branch), [level, stack, branch]);
  const workflowLines = useMemo(() => workflowYaml.split('\n'), [workflowYaml]);
  const activePlatform = PLATFORMS.find((p) => p.id === selectedPlatform) || PLATFORMS[0];

  const filteredPlatforms = useMemo(() => {
    let list = PLATFORMS;
    if (donutSlice === 'pr') list = list.filter((p) => p.supportsPrInstall);
    if (donutSlice === 'api') list = list.filter((p) => p.supportsApiVerify);
    if (donutSlice === 'auto') list = list.filter((p) => p.supportsAutoDeploy);

    if (platformFilter === 'pr-install') list = list.filter((p) => p.supportsPrInstall);
    if (platformFilter === 'api-verify') list = list.filter((p) => p.supportsApiVerify);
    if (platformFilter === 'manual') list = list.filter((p) => !p.supportsPrInstall);
    return list;
  }, [donutSlice, platformFilter]);

  // Scroll glass refinement & scroll-spy for floating notch indicator
  useEffect(() => {
    const onScroll = () => {
      setScrolled(window.scrollY > 40);
      const scrollMid = window.scrollY + window.innerHeight * 0.3;
      let current = 'inicio';
      for (const item of NAV_ITEMS) {
        const el = document.getElementById(item.id);
        if (el && el.offsetTop <= scrollMid) {
          current = item.id;
        }
      }
      setActiveNav(current);
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  // Recompute sliding indicator inside the top notch
  useEffect(() => {
    const updateIndicator = () => {
      const track = navTrackRef.current;
      const el = navBtnRefs.current[activeNav];
      if (!track || !el) return;
      const trackRect = track.getBoundingClientRect();
      const elRect = el.getBoundingClientRect();
      setIndicator({
        left: elRect.left - trackRect.left,
        width: elRect.width,
        visible: true,
      });
    };
    updateIndicator();
    window.addEventListener('resize', updateIndicator);
    return () => window.removeEventListener('resize', updateIndicator);
  }, [activeNav]);

  // Close floating panels on Escape
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setDrawerPlatform(null);
        setWorkflowExpanded(false);
        setWidgetExpanded(false);
        setMobileMenuOpen(false);
        setCreatorOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const toggleTheme = () => {
    setDark((prev) => {
      const next = !prev;
      document.documentElement.classList.toggle('dark', next);
      return next;
    });
  };

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1800);
    } catch {
      setCopiedId(null);
    }
  };

  const downloadFile = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const runLiveAudit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuditError(null);
    setAuditResult(null);

    const base = studioServerUrl.trim().replace(/\/+$/, '');
    if (!base) {
      setAuditError(
        'Modo estático activo: GitHub Pages no ejecuta análisis anti-SSRF ni empaqueta ZIP en el navegador. Indica la URL HTTPS de tu servidor A!!A Studio o usa el generador autónomo de GitHub Actions.'
      );
      return;
    }

    let parsedBase: URL;
    try {
      parsedBase = new URL(base);
      if (parsedBase.protocol !== 'https:' && parsedBase.hostname !== 'localhost') {
        setAuditError('La URL de tu instancia A!!A Studio debe usar HTTPS (o localhost en desarrollo).');
        return;
      }
    } catch {
      setAuditError('La URL del servidor A!!A Studio no es válida.');
      return;
    }

    setAuditBusy(true);
    try {
      const res = await fetch(`${parsedBase.origin}/api/public-audit/site`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: auditUrl.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        setAuditError(data?.error || `El servidor respondió HTTP ${res.status}.`);
      } else {
        setAuditResult({
          finalUrl: String(data.finalUrl || auditUrl),
          totalBytes: Number(data.totalBytes || 0),
          potentialSavingsBytes: Number(data.potentialSavingsBytes || 0),
          warnings: Array.isArray(data.warnings) ? data.warnings : [],
          downloadUrl: data.downloadPath ? `${parsedBase.origin}${data.downloadPath}` : undefined,
          hostingEvidence: String(data.hostingTier || 'desconocido'),
          detectedHost: String(data.detectedHost || 'unknown'),
          optimizationScopeNote: String(data.optimizationScopeNote || ''),
          analyzedCount: Array.isArray(data.analyzedResources) ? data.analyzedResources.length : 0,
          skippedCount: Array.isArray(data.skippedResources) ? data.skippedResources.length : 0,
          failedCount: Array.isArray(data.failedResources) ? data.failedResources.length : 0,
        });
      }
    } catch {
      setAuditError('No se pudo conectar con la instancia A!!A Studio (revisa CORS y disponibilidad HTTPS).');
    } finally {
      setAuditBusy(false);
    }
  };

  return (
    <div className="relative min-h-screen text-slate-900 dark:text-slate-100">
      {/* Ambient blurred atmospheric layer */}
      <div className="portal-ambient" aria-hidden="true">
        <div
          className="portal-orb h-[26rem] w-[26rem] bg-blue-400/25 dark:bg-blue-600/28"
          style={{ top: '-6rem', left: '-4rem' }}
        />
        <div
          className="portal-orb h-[22rem] w-[22rem] bg-emerald-400/22 dark:bg-emerald-500/20"
          style={{ top: '12rem', right: '-4rem', animationDelay: '-6s' }}
        />
        <div
          className="portal-orb h-[28rem] w-[28rem] bg-indigo-400/20 dark:bg-indigo-500/22"
          style={{ bottom: '-8rem', left: '34%', animationDelay: '-11s' }}
        />
      </div>
      <div className="portal-grid-veil" aria-hidden="true" />

      {/* Floating top notch navigation bar (Dynamic-Island style with touch animation) */}
      <header className="pointer-events-none fixed inset-x-0 top-3.5 z-40 flex justify-center px-3 sm:px-5">
        <div
          className={`pointer-events-auto flex h-12 w-full max-w-4xl items-center justify-between gap-2 rounded-full px-2.5 transition-all duration-300 ${
            scrolled ? 'glass-notch glass-notch-scrolled max-w-3xl' : 'glass-notch'
          }`}
        >
          {/* Left: Clean Brand Wordmark */}
          <a
            href="#inicio"
            onPointerDown={navRipple.trigger}
            className="touch-surface flex h-9 shrink-0 items-center rounded-full px-3 font-display text-base font-extrabold tracking-tight text-slate-900 dark:text-white"
          >
            <TouchRipple ripples={navRipple.ripples} />
            <span className="relative z-10">A!!A</span>
          </a>

          {/* Center: Sliding indicator navigation links */}
          <nav
            ref={navTrackRef}
            aria-label="Navegación principal"
            className="relative hidden items-center gap-0.5 rounded-full bg-slate-900/5 p-1 md:flex dark:bg-white/5"
          >
            <span
              aria-hidden="true"
              className="pointer-events-none absolute top-1 bottom-1 left-0 rounded-full bg-white shadow-sm transition-all duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] dark:bg-white/15"
              style={{
                width: indicator.width,
                transform: `translate3d(${indicator.left}px, 0, 0)`,
                opacity: indicator.visible ? 1 : 0,
              }}
            />
            {NAV_ITEMS.map((item) => {
              const isActive = activeNav === item.id;
              return (
                <a
                  key={item.id}
                  ref={(el) => {
                    navBtnRefs.current[item.id] = el;
                  }}
                  href={`#${item.id}`}
                  onPointerDown={navRipple.trigger}
                  onClick={() => setActiveNav(item.id)}
                  className={`touch-surface relative z-10 whitespace-nowrap rounded-full px-3.5 py-1.5 text-xs font-semibold transition-colors ${
                    isActive
                      ? 'text-slate-950 dark:text-white'
                      : 'text-slate-600 hover:text-slate-950 dark:text-slate-300 dark:hover:text-white'
                  }`}
                >
                  {item.label}
                </a>
              );
            })}
          </nav>

          {/* Right: Theme toggle + primary CTA + mobile drawer button */}
          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={toggleTheme}
              onPointerDown={ctaRipple.trigger}
              aria-label="Cambiar tema claro u oscuro"
              className="touch-surface flex h-9 w-9 items-center justify-center rounded-full border border-slate-300/60 bg-white/55 text-slate-700 hover:bg-white/85 dark:border-white/15 dark:bg-white/8 dark:text-slate-200 dark:hover:bg-white/15"
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <a
              href="#instalar"
              onPointerDown={ctaRipple.trigger}
              className="touch-surface hidden h-9 items-center gap-1.5 whitespace-nowrap rounded-full bg-blue-600 px-4 text-xs font-semibold text-white shadow-sm hover:bg-blue-700 sm:inline-flex"
            >
              <TouchRipple ripples={ctaRipple.ripples} />
              <span className="relative z-10">Instalar</span>
              <ArrowUpRight className="relative z-10 h-3.5 w-3.5" />
            </a>
            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label={mobileMenuOpen ? 'Cerrar menú' : 'Abrir menú'}
              className="touch-surface flex h-9 w-9 items-center justify-center rounded-full border border-slate-300/60 bg-white/55 text-slate-700 md:hidden dark:border-white/15 dark:bg-white/8 dark:text-slate-200"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>
      </header>

      {/* Floating mobile blurred sheet */}
      {mobileMenuOpen && (
        <div
          className="backdrop-reveal fixed inset-0 z-30 bg-slate-950/35 backdrop-blur-md md:hidden"
          onClick={() => setMobileMenuOpen(false)}
        >
          <div
            className="glass-panel-strong panel-reveal mx-4 mt-20 rounded-3xl p-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="grid gap-1.5">
              {NAV_ITEMS.map((item) => (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  onClick={() => {
                    setActiveNav(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`touch-surface flex items-center justify-between rounded-2xl px-4 py-3 text-sm font-semibold ${
                    activeNav === item.id
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-800 hover:bg-white/70 dark:text-slate-100 dark:hover:bg-white/10'
                  }`}
                >
                  <span>{item.label}</span>
                  <ArrowRight className="h-4 w-4 opacity-70" />
                </a>
              ))}
            </div>
          </div>
        </div>
      )}

      <main className="relative z-10 mx-auto max-w-6xl px-4 pt-24 pb-20 sm:px-6 md:pt-28">
        {/* Hero with floating interactive glass widgets */}
        <section id="inicio" className="scroll-mt-24 py-10 md:py-16">
          <div className="grid items-center gap-10 lg:grid-cols-12">
            <div className="lg:col-span-6">
              <p className="mb-3 font-mono text-xs font-semibold uppercase tracking-[0.16em] text-blue-700 dark:text-blue-300">
                Portal autónomo · GitHub Pages
              </p>
              <h1
                className="font-display font-extrabold leading-[1.05] tracking-tight text-slate-950 dark:text-white"
                style={{ fontSize: 'clamp(2.3rem, 4.4vw, 3.85rem)', textWrap: 'balance' }}
              >
                A!!A optimiza y automatiza tus repositorios sin servidor central.
              </h1>
              <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-700 sm:text-lg dark:text-slate-300">
                Genera flujos reales para GitHub Actions, inspecciona kits verificables para 8 plataformas y conecta una instancia HTTPS cuando quieras auditar sitios externos con protección anti-SSRF.
              </p>
              <div className="mt-8 flex flex-wrap items-center gap-3">
                <a
                  href="#instalar"
                  onPointerDown={ctaRipple.trigger}
                  className="touch-surface inline-flex items-center gap-2 rounded-full bg-blue-600 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-blue-600/25 hover:bg-blue-700"
                >
                  <TouchRipple ripples={ctaRipple.ripples} />
                  <span className="relative z-10">Generar workflow</span>
                  <ArrowRight className="relative z-10 h-4 w-4" />
                </a>
                <a
                  href="#plataformas"
                  className="touch-surface glass-panel inline-flex items-center gap-2 rounded-full px-6 py-3 text-sm font-semibold text-slate-800 hover:bg-white/80 dark:text-slate-100 dark:hover:bg-slate-800/70"
                >
                  Explorar 8 plataformas
                </a>
              </div>
              <div className="mt-8 flex flex-wrap gap-x-6 gap-y-2 border-t border-slate-300/60 pt-5 text-xs font-medium text-slate-600 dark:border-slate-700/60 dark:text-slate-400">
                <span>Sin secretos en el navegador</span>
                <span>Originales preservados</span>
                <span>Evidencia real sin simulaciones</span>
              </div>
            </div>

            {/* Interactive floating glass widget cluster */}
            <div className="relative space-y-4 lg:col-span-6">
              {/* Widget 1: Capability Donut (real counts) */}
              <div className="glass-panel float-card-a rounded-3xl p-5 sm:p-6">
                <div className="mb-4 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Sparkles className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                    <h2 className="font-display text-sm font-bold text-slate-900 dark:text-white">
                      Cobertura real multiplataforma
                    </h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => setWidgetExpanded(true)}
                    className="touch-surface inline-flex items-center gap-1 rounded-full border border-slate-300/60 bg-white/50 px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-white/80 dark:border-slate-700 dark:bg-slate-900/50 dark:text-slate-200"
                  >
                    <Maximize2 className="h-3 w-3" />
                    Expandir
                  </button>
                </div>
                <CapabilityDonut selectedSlice={donutSlice} onSelectSlice={setDonutSlice} />
              </div>

              {/* Widget 2: Live Workflow Flow SVG (reacts to level/stack/branch) */}
              <div className="glass-panel float-card-b rounded-3xl p-5 sm:ml-6">
                <WorkflowFlowWidget level={level} stack={stack} branch={branch} />
              </div>
            </div>
          </div>
        </section>

        {/* Autonomous GitHub Actions generator */}
        <section id="instalar" className="scroll-mt-24 py-14">
          <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
            <div className="max-w-2xl">
              <p className="mb-2 font-mono text-xs font-semibold uppercase tracking-[0.14em] text-blue-700 dark:text-blue-300">
                Configuración autónoma
              </p>
              <h2 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">
                Generador de GitHub Actions
              </h2>
              <p className="mt-2 text-sm text-slate-600 sm:text-base dark:text-slate-400">
                Personaliza y descarga un workflow listo para <code className="font-mono text-xs">.github/workflows/</code> sin depender de ningún servidor central.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setWorkflowExpanded(true)}
              className="touch-surface glass-panel inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold text-slate-800 hover:bg-white/80 dark:text-slate-100 dark:hover:bg-slate-800/70"
            >
              <Maximize2 className="h-3.5 w-3.5" />
              Vista flotante completa
            </button>
          </div>

          <div className="grid gap-6 lg:grid-cols-12">
            <div className="glass-panel space-y-5 rounded-3xl p-6 lg:col-span-4">
              <div>
                <label className="mb-2 block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Nivel de optimización
                </label>
                <div className="grid grid-cols-3 gap-1.5 rounded-2xl bg-slate-900/5 p-1 dark:bg-white/5">
                  {(['analyze', 'safe', 'advanced'] as OptLevel[]).map((opt) => (
                    <button
                      key={opt}
                      type="button"
                      onClick={() => setLevel(opt)}
                      className={`touch-surface rounded-xl px-2 py-2 text-xs font-semibold transition ${
                        level === opt
                          ? 'bg-blue-600 text-white shadow-sm'
                          : 'text-slate-700 hover:bg-white/60 dark:text-slate-300 dark:hover:bg-white/10'
                      }`}
                    >
                      {opt === 'analyze' ? 'Analizar' : opt === 'safe' ? 'Seguro' : 'Avanzado'}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label htmlFor="portal-stack" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Tipo de proyecto
                </label>
                <select
                  id="portal-stack"
                  value={stack}
                  onChange={(e) => setStack(e.target.value as StackOption)}
                  className="w-full rounded-2xl border border-slate-300/70 bg-white/75 px-3.5 py-2.5 text-sm text-slate-900 backdrop-blur dark:border-slate-700 dark:bg-slate-950/75 dark:text-white"
                >
                  <option value="vite-react">Vite / React / Node.js</option>
                  <option value="node-express">Node.js / Express</option>
                  <option value="static-html">HTML / CSS / JS estático</option>
                  <option value="python">Python 3</option>
                </select>
              </div>

              <div>
                <label htmlFor="portal-branch" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Rama principal
                </label>
                <input
                  id="portal-branch"
                  type="text"
                  value={branch}
                  onChange={(e) => setBranch(e.target.value)}
                  className="w-full rounded-2xl border border-slate-300/70 bg-white/75 px-3.5 py-2.5 font-mono text-sm text-slate-900 backdrop-blur dark:border-slate-700 dark:bg-slate-950/75 dark:text-white"
                />
              </div>

              <div className="flex items-center justify-between rounded-2xl border border-white/55 bg-white/40 px-3.5 py-2.5 text-xs dark:border-slate-700/60 dark:bg-slate-900/40">
                <span className="text-slate-600 dark:text-slate-400">Líneas generadas</span>
                <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                  {workflowLines.length} líneas
                </span>
              </div>

              <div className="flex flex-col gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => downloadFile(`aia-${level}.yml`, workflowYaml)}
                  className="touch-surface inline-flex items-center justify-center gap-2 rounded-full bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-md shadow-blue-600/20 hover:bg-blue-700"
                >
                  <Download className="h-4 w-4" />
                  Descargar workflow (.yml)
                </button>
                <button
                  type="button"
                  onClick={() => copyText('workflow', workflowYaml)}
                  className="touch-surface inline-flex items-center justify-center gap-2 rounded-full border border-slate-300/70 bg-white/60 px-4 py-2.5 text-sm font-medium text-slate-800 hover:bg-white/90 dark:border-slate-700 dark:bg-slate-900/60 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  {copiedId === 'workflow' ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
                  {copiedId === 'workflow' ? 'Copiado' : 'Copiar YAML'}
                </button>
              </div>
            </div>

            <div className="glass-panel overflow-hidden rounded-3xl lg:col-span-8">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-300/50 bg-slate-900/5 px-5 py-3 text-xs dark:border-slate-700/70 dark:bg-slate-950/50">
                <span className="font-mono font-medium text-slate-700 dark:text-slate-200">
                  .github/workflows/aia-{level}.yml
                </span>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-[11px] text-blue-700 dark:text-blue-300">
                    contents: {level === 'analyze' ? 'read' : 'write'}
                  </span>
                  <button
                    type="button"
                    onClick={() => setWorkflowExpanded(true)}
                    aria-label="Expandir código en pantalla completa"
                    className="touch-surface rounded-full p-1.5 text-slate-600 hover:bg-white/70 dark:text-slate-300 dark:hover:bg-white/10"
                  >
                    <Maximize2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
              <pre className="max-h-[420px] overflow-auto bg-slate-950/92 p-5 font-mono text-xs leading-relaxed text-slate-100">
                {workflowYaml}
              </pre>
            </div>
          </div>
        </section>

        {/* External static site test */}
        <section id="probar" className="scroll-mt-24 py-14">
          <div className="mb-8 max-w-2xl">
            <p className="mb-2 font-mono text-xs font-semibold uppercase tracking-[0.14em] text-emerald-700 dark:text-emerald-300">
              Diagnóstico real
            </p>
            <h2 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">
              Probar un sitio web estático
            </h2>
            <p className="mt-2 text-sm text-slate-600 sm:text-base dark:text-slate-400">
              Este portal nunca simula métricas. Para inspeccionar una URL externa con protección anti-SSRF y descargar el ZIP optimizado (15 min), conecta tu instancia HTTPS de A!!A Studio.
            </p>
          </div>

          <form onSubmit={runLiveAudit} className="glass-panel grid gap-4 rounded-3xl p-6 md:grid-cols-12">
            <div className="md:col-span-5">
              <label htmlFor="audit-url" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                URL del sitio público a analizar
              </label>
              <input
                id="audit-url"
                type="url"
                required
                placeholder="https://tusitio.example.com"
                value={auditUrl}
                onChange={(e) => setAuditUrl(e.target.value)}
                className="w-full rounded-2xl border border-slate-300/70 bg-white/75 px-4 py-2.5 text-sm text-slate-900 backdrop-blur dark:border-slate-700 dark:bg-slate-950/75 dark:text-white"
              />
            </div>
            <div className="md:col-span-5">
              <label htmlFor="studio-url" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                URL de tu A!!A Studio (opcional, HTTPS)
              </label>
              <input
                id="studio-url"
                type="url"
                placeholder="https://tu-aia-studio.run.app"
                value={studioServerUrl}
                onChange={(e) => setStudioServerUrl(e.target.value)}
                className="w-full rounded-2xl border border-slate-300/70 bg-white/75 px-4 py-2.5 text-sm text-slate-900 backdrop-blur dark:border-slate-700 dark:bg-slate-950/75 dark:text-white"
              />
            </div>
            <div className="flex items-end md:col-span-2">
              <button
                type="submit"
                disabled={auditBusy}
                className="touch-surface inline-flex h-[42px] w-full items-center justify-center gap-2 rounded-full bg-blue-600 px-4 text-sm font-semibold text-white shadow-md shadow-blue-600/20 hover:bg-blue-700 disabled:opacity-60"
              >
                <Globe className="h-4 w-4" />
                {auditBusy ? 'Auditando...' : 'Analizar'}
              </button>
            </div>

            {auditError && (
              <div className="rounded-2xl border border-amber-500/35 bg-amber-500/12 px-4 py-3 text-sm text-amber-900 md:col-span-12 dark:text-amber-200">
                {auditError}
              </div>
            )}

            {auditResult && (
              <div className="panel-reveal space-y-4 rounded-2xl border border-emerald-500/35 bg-emerald-500/10 p-5 text-sm md:col-span-12">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-emerald-900 dark:text-emerald-200">
                    Medido: {auditResult.finalUrl} ({formatBytes(auditResult.totalBytes)})
                  </span>
                  <span className="text-xs text-slate-700 dark:text-slate-300">
                    Alojamiento: <strong>{auditResult.detectedHost}</strong> ({auditResult.hostingEvidence})
                  </span>
                </div>

                <AuditVisualBreakdown
                  totalBytes={auditResult.totalBytes}
                  potentialSavingsBytes={auditResult.potentialSavingsBytes}
                  analyzedCount={auditResult.analyzedCount}
                  skippedCount={auditResult.skippedCount}
                  failedCount={auditResult.failedCount}
                />

                {auditResult.optimizationScopeNote && (
                  <p className="text-xs text-amber-900 dark:text-amber-200">
                    Alcance: {auditResult.optimizationScopeNote}
                  </p>
                )}
                {auditResult.warnings.length > 0 && (
                  <ul className="list-inside list-disc text-xs text-slate-700 dark:text-slate-300">
                    {auditResult.warnings.map((w, i) => (
                      <li key={i}>{w}</li>
                    ))}
                  </ul>
                )}
                {auditResult.downloadUrl && (
                  <a
                    href={auditResult.downloadUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="touch-surface inline-flex items-center gap-1.5 rounded-full bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-700"
                  >
                    Descargar ZIP temporal (15 min)
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                )}
              </div>
            )}
          </form>
        </section>

        {/* 8-platform capability matrix + expandable floating drawers */}
        <section id="plataformas" className="scroll-mt-24 py-14">
          <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
            <div className="max-w-2xl">
              <p className="mb-2 font-mono text-xs font-semibold uppercase tracking-[0.14em] text-indigo-700 dark:text-indigo-300">
                8 integraciones verificables
              </p>
              <h2 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">
                Matriz multiplataforma interactiva
              </h2>
              <p className="mt-2 text-sm text-slate-600 sm:text-base dark:text-slate-400">
                Pulsa cualquier tarjeta para desplegar su panel flotante con configuración completa, copia rápida y descarga directa.
              </p>
            </div>

            <div className="flex flex-wrap gap-1.5 rounded-full bg-slate-900/5 p-1 backdrop-blur dark:bg-white/5">
              {(
                [
                  { id: 'all', label: 'Todas' },
                  { id: 'pr-install', label: 'Vía PR' },
                  { id: 'api-verify', label: 'API verificable' },
                  { id: 'manual', label: 'Manual' },
                ] as Array<{ id: PlatformFilter; label: string }>
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setPlatformFilter(tab.id);
                    if (tab.id === 'all') setDonutSlice('all');
                  }}
                  className={`touch-surface whitespace-nowrap rounded-full px-3.5 py-1.5 text-xs font-semibold transition ${
                    platformFilter === tab.id
                      ? 'bg-white text-slate-950 shadow-sm dark:bg-white/15 dark:text-white'
                      : 'text-slate-600 hover:text-slate-950 dark:text-slate-300 dark:hover:text-white'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {filteredPlatforms.map((p) => {
              const active = selectedPlatform === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => {
                    setSelectedPlatform(p.id);
                    setDrawerPlatform(p);
                  }}
                  className={`touch-surface glass-panel group flex flex-col justify-between rounded-3xl p-5 text-left transition duration-200 hover:-translate-y-1 ${
                    active ? 'ring-2 ring-blue-500/60' : ''
                  }`}
                >
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <h3 className="font-display text-base font-bold text-slate-900 dark:text-white">{p.name}</h3>
                      <ArrowUpRight className="h-4 w-4 shrink-0 text-slate-400 transition group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-blue-600 dark:group-hover:text-blue-400" />
                    </div>
                    <p className="mt-1.5 font-mono text-[11px] text-blue-700 dark:text-blue-300">{p.fileName}</p>
                    <p className="mt-3 text-xs leading-relaxed text-slate-600 dark:text-slate-300">{p.detect}</p>
                  </div>

                  {/* Mini SVG capability bar (5 real stages) */}
                  <div className="mt-4 pt-3 border-t border-slate-300/50 dark:border-slate-700/60">
                    <div className="mb-1.5 flex items-center justify-between text-[10px] font-medium text-slate-500 dark:text-slate-400">
                      <span>Capacidades</span>
                      <span className="font-mono">{p.supportsPrInstall ? 'PR' : 'Manual'}</span>
                    </div>
                    <div className="grid grid-cols-5 gap-1">
                      <span className="h-1.5 rounded-full bg-blue-500" title="Detectar" />
                      <span className="h-1.5 rounded-full bg-blue-500" title="Generar" />
                      <span
                        className={`h-1.5 rounded-full ${p.supportsPrInstall ? 'bg-indigo-500' : 'bg-slate-300/80 dark:bg-slate-700'}`}
                        title="Instalar vía PR"
                      />
                      <span
                        className={`h-1.5 rounded-full ${p.supportsAutoDeploy ? 'bg-emerald-500' : 'bg-amber-400/75'}`}
                        title="Desplegar"
                      />
                      <span
                        className={`h-1.5 rounded-full ${p.supportsApiVerify ? 'bg-emerald-500' : 'bg-slate-300/80 dark:bg-slate-700'}`}
                        title="Verificar"
                      />
                    </div>
                  </div>
                </button>
              );
            })}
          </div>

          {filteredPlatforms.length === 0 && (
            <div className="glass-panel mt-4 rounded-3xl p-8 text-center text-sm text-slate-600 dark:text-slate-300">
              No hay plataformas que coincidan con los filtros combinados.{' '}
              <button
                type="button"
                onClick={() => {
                  setPlatformFilter('all');
                  setDonutSlice('all');
                }}
                className="font-semibold text-blue-600 underline dark:text-blue-400"
              >
                Restablecer vista
              </button>
            </div>
          )}

          {/* Inline quick preview bar for selected platform */}
          <div className="glass-panel mt-6 overflow-hidden rounded-3xl">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-300/50 bg-slate-900/5 px-5 py-3.5 dark:border-slate-700/70 dark:bg-slate-950/50">
              <div>
                <p className="text-sm font-bold text-slate-900 dark:text-white">
                  {activePlatform.name} ·{' '}
                  <code className="font-mono text-xs font-medium text-blue-700 dark:text-blue-300">
                    {activePlatform.fileName}
                  </code>
                </p>
                <p className="text-xs text-slate-600 dark:text-slate-400">{activePlatform.manualNote}</p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setDrawerPlatform(activePlatform)}
                  className="touch-surface inline-flex items-center gap-1.5 rounded-full border border-slate-300/70 bg-white/60 px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-white dark:border-slate-700 dark:bg-slate-900/60 dark:text-slate-200"
                >
                  <Maximize2 className="h-3.5 w-3.5" />
                  Abrir panel flotante
                </button>
                <button
                  type="button"
                  onClick={() => copyText(activePlatform.id, activePlatform.snippet)}
                  className="touch-surface inline-flex items-center gap-1.5 rounded-full border border-slate-300/70 bg-white/60 px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-white dark:border-slate-700 dark:bg-slate-900/60 dark:text-slate-200"
                >
                  {copiedId === activePlatform.id ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedId === activePlatform.id ? 'Copiado' : 'Copiar'}
                </button>
                <button
                  type="button"
                  onClick={() => downloadFile(activePlatform.fileName.split('/').pop() || 'config.txt', activePlatform.snippet)}
                  className="touch-surface inline-flex items-center gap-1.5 rounded-full bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"
                >
                  <Download className="h-3.5 w-3.5" />
                  Descargar
                </button>
              </div>
            </div>
            <pre className="overflow-x-auto bg-slate-950/92 p-5 font-mono text-xs leading-relaxed text-slate-100">
              {activePlatform.snippet}
            </pre>
          </div>
        </section>

        {/* Expandable floating adoption guides */}
        <section id="guias" className="scroll-mt-24 py-14">
          <div className="mb-8 max-w-2xl">
            <p className="mb-2 font-mono text-xs font-semibold uppercase tracking-[0.14em] text-blue-700 dark:text-blue-300">
              Adopción guiada
            </p>
            <h2 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">Guía rápida interactiva</h2>
          </div>

          <div className="space-y-3">
            {GUIDE_STEPS.map((step) => {
              const Icon = step.icon;
              const isOpen = expandedGuide === step.num;
              return (
                <div key={step.num} className="glass-panel overflow-hidden rounded-3xl transition-all duration-300">
                  <button
                    type="button"
                    onClick={() => setExpandedGuide(isOpen ? '' : step.num)}
                    className="touch-surface flex w-full items-center justify-between gap-4 px-6 py-5 text-left"
                  >
                    <div className="flex items-center gap-4">
                      <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-2xl bg-blue-600/12 text-blue-700 dark:bg-blue-500/20 dark:text-blue-300">
                        <Icon className="h-5 w-5" />
                      </span>
                      <div>
                        <p className="font-mono text-[11px] font-semibold text-blue-700 dark:text-blue-300">
                          Paso {step.num}
                        </p>
                        <h3 className="font-display text-base font-bold text-slate-900 sm:text-lg dark:text-white">
                          {step.title}
                        </h3>
                        <p className="text-xs text-slate-600 sm:text-sm dark:text-slate-400">{step.summary}</p>
                      </div>
                    </div>
                    <ChevronDown
                      className={`h-5 w-5 shrink-0 text-slate-500 transition-transform duration-300 ${
                        isOpen ? 'rotate-180 text-blue-600 dark:text-blue-400' : ''
                      }`}
                    />
                  </button>
                  {isOpen && (
                    <div className="panel-reveal border-t border-slate-300/45 px-6 py-5 dark:border-slate-700/60">
                      <p className="max-w-3xl text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                        {step.detail}
                      </p>
                      <a
                        href={step.target}
                        className="touch-surface mt-4 inline-flex items-center gap-1.5 rounded-full bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700"
                      >
                        {step.cta}
                        <ArrowRight className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        {/* Quiet architectural summary strip */}
        <section className="glass-panel mt-6 grid gap-6 rounded-3xl p-6 sm:grid-cols-3">
          <div className="flex gap-3">
            <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-blue-600 dark:text-blue-400" />
            <div>
              <p className="text-sm font-bold text-slate-900 dark:text-white">Instalación mínima</p>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Sin tokens ni secretos expuestos en el navegador estático.
              </p>
            </div>
          </div>
          <div className="flex gap-3">
            <Zap className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <div>
              <p className="text-sm font-bold text-slate-900 dark:text-white">Ejecución propia</p>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Cada verificación corre en los GitHub Actions del propietario.
              </p>
            </div>
          </div>
          <div className="flex gap-3">
            <Lock className="mt-0.5 h-5 w-5 shrink-0 text-indigo-600 dark:text-indigo-400" />
            <div>
              <p className="text-sm font-bold text-slate-900 dark:text-white">Evidencia verificable</p>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Nunca declaramos un despliegue confirmado sin estado real de API.
              </p>
            </div>
          </div>
        </section>
      </main>

      <footer className="relative z-10 border-t border-slate-300/50 py-10 text-center text-xs text-slate-600 dark:border-slate-800/80 dark:text-slate-400">
        <div className="mx-auto flex max-w-6xl flex-col items-center gap-3 px-4">
          <p>A!!A Portal · Sitio estático portable preparado para GitHub Pages.</p>
          <div className="flex flex-col items-center gap-2.5">
            <button
              type="button"
              onClick={() => setCreatorOpen((v) => !v)}
              aria-expanded={creatorOpen}
              aria-controls="mbm-creator-panel"
              className="touch-surface glass-panel inline-flex items-center gap-2 rounded-full px-4 py-1.5 text-xs font-medium text-slate-700 hover:bg-white/80 dark:text-slate-200 dark:hover:bg-slate-800/70"
            >
              <span>
                Creado por <strong className="font-display font-bold tracking-wide text-slate-900 dark:text-white">MBM</strong>
              </span>
              <ChevronDown
                className={`h-3.5 w-3.5 text-blue-600 transition-transform duration-300 dark:text-blue-400 ${
                  creatorOpen ? 'rotate-180' : ''
                }`}
              />
            </button>
            {creatorOpen && (
              <div
                id="mbm-creator-panel"
                className="glass-panel-strong panel-reveal rounded-2xl px-5 py-2.5 text-center"
              >
                <p className="font-display text-sm font-bold tracking-tight text-slate-900 dark:text-white">
                  Marlon Baez Mendez
                </p>
              </div>
            )}
          </div>
        </div>
      </footer>

      {/* Expandable floating platform drawer / modal */}
      {drawerPlatform && (
        <div
          className="backdrop-reveal fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 p-4 backdrop-blur-xl"
          onClick={() => setDrawerPlatform(null)}
        >
          <div
            className="glass-panel-strong panel-reveal flex max-h-[88vh] w-full max-w-2xl flex-col overflow-hidden rounded-3xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 border-b border-slate-300/50 px-6 py-5 dark:border-slate-700/70">
              <div>
                <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-blue-700 dark:text-blue-300">
                  Integración detallada
                </p>
                <h3 className="mt-1 font-display text-xl font-bold text-slate-900 dark:text-white">
                  {drawerPlatform.name}
                </h3>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">{drawerPlatform.manualNote}</p>
              </div>
              <button
                type="button"
                onClick={() => setDrawerPlatform(null)}
                aria-label="Cerrar panel"
                className="touch-surface flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-slate-300/70 bg-white/60 text-slate-700 hover:bg-white dark:border-slate-700 dark:bg-slate-900/70 dark:text-slate-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-5 overflow-y-auto px-6 py-5">
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {[
                  { label: 'Detectar', value: drawerPlatform.detect },
                  { label: 'Generar config', value: drawerPlatform.generate },
                  { label: 'Instalar archivos', value: drawerPlatform.install },
                  { label: 'Desplegar', value: drawerPlatform.deploy },
                  { label: 'Verificar', value: drawerPlatform.verify },
                  { label: 'Archivo', value: drawerPlatform.fileName },
                ].map((row) => (
                  <div
                    key={row.label}
                    className="rounded-2xl border border-white/55 bg-white/45 px-3.5 py-2.5 dark:border-slate-700/60 dark:bg-slate-900/45"
                  >
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      {row.label}
                    </p>
                    <p className="mt-0.5 text-xs font-semibold text-slate-900 dark:text-white">{row.value}</p>
                  </div>
                ))}
              </div>

              <div className="overflow-hidden rounded-2xl border border-slate-300/60 dark:border-slate-700">
                <div className="flex items-center justify-between bg-slate-900/8 px-4 py-2 text-xs dark:bg-slate-950/70">
                  <span className="font-mono text-slate-700 dark:text-slate-200">{drawerPlatform.fileName}</span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => copyText(`drawer-${drawerPlatform.id}`, drawerPlatform.snippet)}
                      className="touch-surface inline-flex items-center gap-1 rounded-full bg-white/75 px-2.5 py-1 text-[11px] font-semibold text-slate-800 dark:bg-slate-800 dark:text-slate-100"
                    >
                      {copiedId === `drawer-${drawerPlatform.id}` ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                      {copiedId === `drawer-${drawerPlatform.id}` ? 'Copiado' : 'Copiar'}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        downloadFile(drawerPlatform.fileName.split('/').pop() || 'config.txt', drawerPlatform.snippet)
                      }
                      className="touch-surface inline-flex items-center gap-1 rounded-full bg-blue-600 px-2.5 py-1 text-[11px] font-semibold text-white"
                    >
                      <Download className="h-3 w-3" />
                      Descargar
                    </button>
                  </div>
                </div>
                <pre className="overflow-x-auto bg-slate-950 p-4 font-mono text-xs leading-relaxed text-slate-100">
                  {drawerPlatform.snippet}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Expandable floating fullscreen workflow & widgets overlay */}
      {workflowExpanded && (
        <div
          className="backdrop-reveal fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4 backdrop-blur-2xl"
          onClick={() => setWorkflowExpanded(false)}
        >
          <div
            className="glass-panel-strong panel-reveal flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-3xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-4 border-b border-slate-300/50 px-6 py-4 dark:border-slate-700/70">
              <div>
                <p className="font-mono text-xs font-semibold text-blue-700 dark:text-blue-300">
                  .github/workflows/aia-{level}.yml
                </p>
                <h3 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                  Inspector flotante del workflow autónomo
                </h3>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => copyText('workflow-modal', workflowYaml)}
                  className="touch-surface inline-flex items-center gap-1.5 rounded-full border border-slate-300/70 bg-white/70 px-3.5 py-1.5 text-xs font-semibold text-slate-800 dark:border-slate-700 dark:bg-slate-800 dark:text-white"
                >
                  {copiedId === 'workflow-modal' ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedId === 'workflow-modal' ? 'Copiado' : 'Copiar'}
                </button>
                <button
                  type="button"
                  onClick={() => downloadFile(`aia-${level}.yml`, workflowYaml)}
                  className="touch-surface inline-flex items-center gap-1.5 rounded-full bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white"
                >
                  <Download className="h-3.5 w-3.5" />
                  Descargar
                </button>
                <button
                  type="button"
                  onClick={() => setWorkflowExpanded(false)}
                  aria-label="Cerrar vista flotante"
                  className="touch-surface flex h-9 w-9 items-center justify-center rounded-full border border-slate-300/70 bg-white/60 text-slate-700 dark:border-slate-700 dark:bg-slate-900/70 dark:text-slate-200"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div className="grid gap-5 overflow-y-auto p-6 lg:grid-cols-12">
              <div className="space-y-4 lg:col-span-5">
                <div className="rounded-2xl border border-white/55 bg-white/45 p-4 dark:border-slate-700/60 dark:bg-slate-900/45">
                  <WorkflowFlowWidget level={level} stack={stack} branch={branch} />
                </div>
                <div className="rounded-2xl border border-white/55 bg-white/45 p-4 dark:border-slate-700/60 dark:bg-slate-900/45">
                  <CapabilityDonut selectedSlice={donutSlice} onSelectSlice={setDonutSlice} />
                </div>
              </div>
              <div className="overflow-hidden rounded-2xl border border-slate-700/60 bg-slate-950 lg:col-span-7">
                <div className="overflow-auto p-4 font-mono text-xs leading-relaxed text-slate-100">
                  {workflowLines.map((line, idx) => (
                    <div key={idx} className="flex gap-4">
                      <span className="w-6 shrink-0 select-none text-right text-slate-500 tabular-nums">{idx + 1}</span>
                      <span className="whitespace-pre">{line || ' '}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Expandable widget detail modal */}
      {widgetExpanded && (
        <div
          className="backdrop-reveal fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4 backdrop-blur-2xl"
          onClick={() => setWidgetExpanded(false)}
        >
          <div
            className="glass-panel-strong panel-reveal flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-3xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-300/50 px-6 py-4 dark:border-slate-700/70">
              <div>
                <h3 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                  Comparativa real de capacidades ({PLATFORMS.length} plataformas)
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Datos calculados en directo a partir de la matriz verificable de A!!A.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setWidgetExpanded(false)}
                aria-label="Cerrar panel de métricas"
                className="touch-surface flex h-9 w-9 items-center justify-center rounded-full border border-slate-300/70 bg-white/60 text-slate-700 dark:border-slate-700 dark:bg-slate-900/70 dark:text-slate-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-5 overflow-y-auto p-6">
              <CapabilityDonut selectedSlice={donutSlice} onSelectSlice={setDonutSlice} />
              <div className="space-y-2.5">
                {PLATFORMS.map((p) => (
                  <div
                    key={p.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-white/55 bg-white/45 px-4 py-3 text-xs dark:border-slate-700/60 dark:bg-slate-900/45"
                  >
                    <span className="font-display text-sm font-bold text-slate-900 dark:text-white">{p.name}</span>
                    <div className="flex items-center gap-3 text-[11px]">
                      <span className={p.supportsPrInstall ? 'font-semibold text-blue-700 dark:text-blue-300' : 'text-slate-500'}>
                        {p.supportsPrInstall ? 'PR sí' : 'Manual'}
                      </span>
                      <span className={p.supportsApiVerify ? 'font-semibold text-emerald-700 dark:text-emerald-300' : 'text-slate-500'}>
                        {p.supportsApiVerify ? 'API sí' : 'Local'}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          setWidgetExpanded(false);
                          setDrawerPlatform(p);
                        }}
                        className="touch-surface rounded-full bg-blue-600/12 px-3 py-1 font-semibold text-blue-700 hover:bg-blue-600/20 dark:text-blue-300"
                      >
                        Abrir kit
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
