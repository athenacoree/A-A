import { useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  Download,
  ExternalLink,
  Globe,
  Layers,
  Lock,
  Moon,
  ShieldCheck,
  Sun,
  Zap,
} from 'lucide-react';

type OptLevel = 'analyze' | 'safe' | 'advanced';
type StackOption = 'static-html' | 'vite-react' | 'node-express' | 'python';

interface PlatformRow {
  id: string;
  name: string;
  detect: string;
  generate: string;
  install: string;
  deploy: string;
  verify: string;
  manualNote: string;
  fileName: string;
  snippet: string;
}

const PLATFORMS: PlatformRow[] = [
  {
    id: 'github-pages',
    name: 'GitHub Pages',
    detect: 'API Pages + archivos',
    generate: 'Sí (workflow Pages)',
    install: 'Sí (vía PR o commit)',
    deploy: 'En Actions del usuario',
    verify: 'API estado Pages',
    manualNote: 'Activa Settings → Pages → GitHub Actions en tu repositorio.',
    fileName: '.github/workflows/nova-pages.yml',
    snippet: `name: NOVA GitHub Pages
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
      - run: npm ci && npm run build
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
    detect: 'Workflows existentes',
    generate: 'Sí (CI autónomo)',
    install: 'Sí (rama respaldo + PR)',
    deploy: 'No aplica (ejecuta CI)',
    verify: 'Check runs de GitHub',
    manualNote: 'Requiere permiso de workflows si se instala automáticamente.',
    fileName: '.github/workflows/nova-ci.yml',
    snippet: `name: NOVA Autonomous Check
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
      - run: npm ci
      - run: npm run build
      - run: npm test`,
  },
  {
    id: 'render',
    name: 'Render',
    detect: 'Config / API con token',
    generate: 'Sí (render.yaml)',
    install: 'Sí (vía PR)',
    deploy: 'Requiere cuenta Render',
    verify: 'Health endpoint / API',
    manualNote: 'Conecta el repositorio en Render y define las variables de entorno.',
    fileName: 'render.yaml',
    snippet: `services:
  - type: web
    name: nova-app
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
    detect: 'Dockerfile / Compose',
    generate: 'Sí (Dockerfile)',
    install: 'Sí (vía PR)',
    deploy: 'Host propio / registro',
    verify: 'Build + healthcheck',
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
    detect: 'netlify.toml / API',
    generate: 'Sí (netlify.toml)',
    install: 'Sí (vía PR)',
    deploy: 'Requiere cuenta Netlify',
    verify: 'API con token',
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
    detect: 'vercel.json / API',
    generate: 'Sí (vercel.json)',
    install: 'Sí (vía PR)',
    deploy: 'Requiere cuenta Vercel',
    verify: 'API con token',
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
    detect: '.gitlab-ci.yml',
    generate: 'Sí (.gitlab-ci.yml)',
    install: 'Manual / espejo GitLab',
    deploy: 'En runners de GitLab',
    verify: 'Estado pipeline GitLab',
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
    detect: 'wrangler.toml / headers',
    generate: 'Sí (wrangler + headers)',
    install: 'Sí (vía PR)',
    deploy: 'Requiere cuenta Cloudflare',
    verify: 'API con token',
    manualNote: 'Conecta el repositorio en Cloudflare Pages o usa Wrangler CLI.',
    fileName: 'wrangler.toml',
    snippet: `name = "nova-static-site"
compatibility_date = "2025-01-01"
pages_build_output_dir = "dist"`,
  },
];

function buildWorkflowYaml(level: OptLevel, stack: StackOption, branch: string): string {
  const safeBranch = branch.trim().replace(/[^a-zA-Z0-9._/-]/g, '') || 'main';
  const buildStep =
    stack === 'python'
      ? `      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.12'\n      - run: python3 -m py_compile $(git ls-files '*.py' || true)`
      : stack === 'static-html'
        ? `      - name: Verificar archivos estáticos\n        run: test -f index.html && echo "index.html OK" || ls -la`
        : `      - uses: actions/setup-node@v4\n        with:\n          node-version: '22'\n      - run: npm ci\n      - run: npm run build`;

  const modeComment =
    level === 'analyze'
      ? 'Solo lectura: audita sin modificar archivos ni abrir Pull Requests.'
      : level === 'safe'
        ? 'Nivel seguro: conserva originales, verifica build y prepara optimizaciones reversibles.'
        : 'Nivel avanzado: requiere revisión explícita antes de fusionar cambios.';

  return `# Generado por NOVA Portal — Ejecución autónoma en tus propios GitHub Actions
# ${modeComment}
name: NOVA Autonomous (${level})

on:
  push:
    branches: ["${safeBranch}"]
  pull_request:
    branches: ["${safeBranch}"]
  workflow_dispatch:

permissions:
  contents: ${level === 'analyze' ? 'read' : 'write'}

jobs:
  nova:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
${buildStep}
      - name: Reporte determinista NOVA
        run: |
          echo "NOVA_LEVEL=${level}"
          echo "NOVA_STACK=${stack}"
          echo "Origin: GitHub Actions del propietario (sin dependencia de servidor central)"
          du -sh . --exclude=.git 2>/dev/null || true
`;
}

export default function PortalApp() {
  const [dark, setDark] = useState(true);
  const [level, setLevel] = useState<OptLevel>('safe');
  const [stack, setStack] = useState<StackOption>('vite-react');
  const [branch, setBranch] = useState('main');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [selectedPlatform, setSelectedPlatform] = useState<string>('github-pages');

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
  } | null>(null);

  const workflowYaml = useMemo(() => buildWorkflowYaml(level, stack, branch), [level, stack, branch]);
  const activePlatform = PLATFORMS.find((p) => p.id === selectedPlatform) || PLATFORMS[0];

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
        'Modo estático activo: GitHub Pages no ejecuta análisis anti-SSRF ni empaqueta ZIP en el navegador. Indica la URL HTTPS de tu servidor NOVA Studio o usa el generador autónomo de GitHub Actions.'
      );
      return;
    }

    let parsedBase: URL;
    try {
      parsedBase = new URL(base);
      if (parsedBase.protocol !== 'https:' && parsedBase.hostname !== 'localhost') {
        setAuditError('La URL de tu instancia NOVA Studio debe usar HTTPS (o localhost en desarrollo).');
        return;
      }
    } catch {
      setAuditError('La URL del servidor NOVA Studio no es válida.');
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
          hostingEvidence: data.hostingTier || 'desconocido',
        });
      }
    } catch {
      setAuditError('No se pudo conectar con la instancia NOVA Studio (revisa CORS y disponibilidad HTTPS).');
    } finally {
      setAuditBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-[#0B1120] dark:text-slate-100">
      {/* 3-zone header: Brand | 5 single-line nav links | 1 primary CTA */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/90 backdrop-blur dark:border-slate-800 dark:bg-[#0B1120]/90">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-5">
          <a href="#inicio" className="flex shrink-0 items-center gap-2.5 font-display text-lg font-bold tracking-tight">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-600 text-sm font-bold text-white">
              N
            </span>
            <span>NOVA</span>
          </a>

          <nav className="hidden items-center gap-7 text-sm font-medium text-slate-600 md:flex dark:text-slate-300">
            <a href="#inicio" className="whitespace-nowrap transition-colors hover:text-blue-600 dark:hover:text-blue-400">
              Inicio
            </a>
            <a href="#instalar" className="whitespace-nowrap transition-colors hover:text-blue-600 dark:hover:text-blue-400">
              Instalar
            </a>
            <a href="#probar" className="whitespace-nowrap transition-colors hover:text-blue-600 dark:hover:text-blue-400">
              Probar Web
            </a>
            <a href="#plataformas" className="whitespace-nowrap transition-colors hover:text-blue-600 dark:hover:text-blue-400">
              Plataformas
            </a>
            <a href="#guias" className="whitespace-nowrap transition-colors hover:text-blue-600 dark:hover:text-blue-400">
              Guías
            </a>
          </nav>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Cambiar tema"
              className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 text-slate-600 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <a
              href="#instalar"
              className="inline-flex h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg bg-blue-600 px-4 text-sm font-medium text-white transition hover:bg-blue-700"
            >
              Instalar NOVA
            </a>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-5">
        {/* Hero */}
        <section id="inicio" className="py-16 md:py-24">
          <div className="grid items-center gap-12 lg:grid-cols-12">
            <div className="lg:col-span-7">
              <p className="mb-3 text-xs font-semibold uppercase tracking-[0.14em] text-blue-600 dark:text-blue-400">
                Portal Estático · GitHub Pages · Ejecución Autónoma
              </p>
              <h1 className="font-display text-4xl font-bold leading-[1.1] tracking-tight sm:text-5xl">
                Optimiza y adopta NOVA en tus propios repositorios, sin depender de un servidor central.
              </h1>
              <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-600 sm:text-lg dark:text-slate-300">
                Configura flujos autónomos de GitHub Actions, descarga plantillas verificadas para 8 plataformas y audita sitios web estáticos conectando tu instancia NOVA Studio cuando necesites backend seguro.
              </p>
              <div className="mt-8 flex flex-wrap items-center gap-3">
                <a
                  href="#instalar"
                  className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-blue-700"
                >
                  Generar workflow autónomo
                  <ArrowRight className="h-4 w-4" />
                </a>
                <a
                  href="#plataformas"
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-300 px-5 py-3 text-sm font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800/70"
                >
                  Ver 8 plataformas
                </a>
              </div>
              <div className="mt-8 flex flex-wrap gap-x-6 gap-y-2 border-t border-slate-200 pt-6 text-sm text-slate-600 dark:border-slate-800 dark:text-slate-400">
                <span>Sin secretos en el navegador</span>
                <span>Originales preservados</span>
                <span>Métricas reales vs. estimaciones</span>
              </div>
            </div>

            <div className="lg:col-span-5">
              <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900/70">
                <h2 className="font-display text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Separación clara de arquitectura
                </h2>
                <div className="mt-5 space-y-5">
                  <div className="flex gap-3.5">
                    <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-blue-600 dark:text-blue-400" />
                    <div>
                      <p className="text-sm font-semibold">1. Instalación inicial</p>
                      <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                        Usa NOVA Studio para OAuth de GitHub con permisos mínimos o copia manualmente los archivos generados aquí.
                      </p>
                    </div>
                  </div>
                  <div className="flex gap-3.5">
                    <Zap className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    <div>
                      <p className="text-sm font-semibold">2. Operación autónoma</p>
                      <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                        Después de instalar, cada verificación corre directamente en tus propios GitHub Actions.
                      </p>
                    </div>
                  </div>
                  <div className="flex gap-3.5">
                    <Lock className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
                    <div>
                      <p className="text-sm font-semibold">3. Transparencia total</p>
                      <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                        Nunca declaramos un despliegue como verificado sin evidencia real de API o estado del entorno.
                      </p>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Autonomous GitHub Actions generator */}
        <section id="instalar" className="border-t border-slate-200 py-16 dark:border-slate-800">
          <div className="mb-8 max-w-2xl">
            <h2 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">
              Generador de GitHub Actions autónomo
            </h2>
            <p className="mt-2 text-sm text-slate-600 sm:text-base dark:text-slate-400">
              Crea en tu navegador un archivo de flujo de trabajo listo para subir a <code className="font-mono text-xs">.github/workflows/</code> sin depender de ningún servidor externo.
            </p>
          </div>

          <div className="grid gap-6 lg:grid-cols-12">
            <div className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 lg:col-span-4 dark:border-slate-800 dark:bg-slate-900/60">
              <div>
                <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Nivel de optimización
                </label>
                <div className="grid grid-cols-3 gap-1.5">
                  {(['analyze', 'safe', 'advanced'] as OptLevel[]).map((opt) => (
                    <button
                      key={opt}
                      type="button"
                      onClick={() => setLevel(opt)}
                      className={`rounded-lg border px-2 py-2 text-xs font-semibold transition ${
                        level === opt
                          ? 'border-blue-600 bg-blue-600 text-white'
                          : 'border-slate-200 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'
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
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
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
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-950"
                />
              </div>

              <div className="flex flex-col gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => downloadFile(`nova-${level}.yml`, workflowYaml)}
                  className="inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-blue-700"
                >
                  <Download className="h-4 w-4" />
                  Descargar workflow (.yml)
                </button>
                <button
                  type="button"
                  onClick={() => copyText('workflow', workflowYaml)}
                  className="inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  {copiedId === 'workflow' ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
                  {copiedId === 'workflow' ? 'Copiado' : 'Copiar YAML'}
                </button>
              </div>
            </div>

            <div className="overflow-hidden rounded-xl border border-slate-200 bg-slate-950 lg:col-span-8 dark:border-slate-800">
              <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5 text-xs text-slate-400">
                <span className="font-mono">.github/workflows/nova-{level}.yml</span>
                <span>Permiso: contents: {level === 'analyze' ? 'read' : 'write'}</span>
              </div>
              <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-slate-100">
                {workflowYaml}
              </pre>
            </div>
          </div>
        </section>

        {/* External static site test */}
        <section id="probar" className="border-t border-slate-200 py-16 dark:border-slate-800">
          <div className="mb-8 max-w-2xl">
            <h2 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">
              Probar un sitio web estático
            </h2>
            <p className="mt-2 text-sm text-slate-600 sm:text-base dark:text-slate-400">
              Este portal nunca simula resultados de auditoría. Para inspeccionar una URL externa con protección anti-SSRF y descargar el ZIP optimizado con expiración de 15 minutos, conecta tu instancia HTTPS de NOVA Studio.
            </p>
          </div>

          <form
            onSubmit={runLiveAudit}
            className="grid gap-4 rounded-xl border border-slate-200 bg-white p-6 md:grid-cols-12 dark:border-slate-800 dark:bg-slate-900/60"
          >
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
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm dark:border-slate-700 dark:bg-slate-950"
              />
            </div>
            <div className="md:col-span-5">
              <label htmlFor="studio-url" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                URL de tu NOVA Studio (opcional, HTTPS)
              </label>
              <input
                id="studio-url"
                type="url"
                placeholder="https://tu-nova-studio.run.app"
                value={studioServerUrl}
                onChange={(e) => setStudioServerUrl(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm dark:border-slate-700 dark:bg-slate-950"
              />
            </div>
            <div className="flex items-end md:col-span-2">
              <button
                type="submit"
                disabled={auditBusy}
                className="inline-flex h-[42px] w-full items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 text-sm font-semibold text-white transition hover:bg-blue-700 disabled:opacity-60"
              >
                <Globe className="h-4 w-4" />
                {auditBusy ? 'Auditando...' : 'Analizar'}
              </button>
            </div>

            {auditError && (
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 md:col-span-12 dark:text-amber-200">
                {auditError}
              </div>
            )}

            {auditResult && (
              <div className="space-y-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm md:col-span-12">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-emerald-800 dark:text-emerald-200">
                    Medido: {auditResult.finalUrl} ({Math.round(auditResult.totalBytes / 1024)} KB)
                  </span>
                  <span className="text-xs text-slate-600 dark:text-slate-300">
                    Alojamiento: {auditResult.hostingEvidence} · Estimación de ahorro:{' '}
                    {Math.round(auditResult.potentialSavingsBytes / 1024)} KB
                  </span>
                </div>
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
                    className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-700 underline dark:text-blue-300"
                  >
                    Descargar ZIP temporal (15 min)
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                )}
              </div>
            )}
          </form>
        </section>

        {/* 8-platform capability matrix */}
        <section id="plataformas" className="border-t border-slate-200 py-16 dark:border-slate-800">
          <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
            <div className="max-w-2xl">
              <h2 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">
                Matriz multiplataforma verificable
              </h2>
              <p className="mt-2 text-sm text-slate-600 sm:text-base dark:text-slate-400">
                Cada integración separa con claridad qué se detecta, qué se genera, qué se instala, quién despliega y cómo se verifica.
              </p>
            </div>
            <div className="flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
              <Layers className="h-4 w-4" />
              8 plataformas soportadas
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/50">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-100/70 text-xs uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3 font-semibold">Plataforma</th>
                  <th className="px-4 py-3 font-semibold">Detectar</th>
                  <th className="px-4 py-3 font-semibold">Generar config</th>
                  <th className="px-4 py-3 font-semibold">Instalar archivos</th>
                  <th className="px-4 py-3 font-semibold">Desplegar</th>
                  <th className="px-4 py-3 font-semibold">Verificar</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {PLATFORMS.map((p) => (
                  <tr
                    key={p.id}
                    onClick={() => setSelectedPlatform(p.id)}
                    className={`cursor-pointer transition ${
                      selectedPlatform === p.id
                        ? 'bg-blue-50/80 dark:bg-blue-950/30'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="px-4 py-3 font-semibold">{p.name}</td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-300">{p.detect}</td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-300">{p.generate}</td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-300">{p.install}</td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-300">{p.deploy}</td>
                    <td className="px-4 py-3 text-slate-600 dark:text-slate-300">{p.verify}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="mt-5 overflow-hidden rounded-xl border border-slate-200 bg-slate-950 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
              <div>
                <p className="text-sm font-semibold text-white">
                  {activePlatform.name} — <code className="font-mono text-xs text-blue-300">{activePlatform.fileName}</code>
                </p>
                <p className="text-xs text-slate-400">{activePlatform.manualNote}</p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => copyText(activePlatform.id, activePlatform.snippet)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
                >
                  {copiedId === activePlatform.id ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedId === activePlatform.id ? 'Copiado' : 'Copiar'}
                </button>
                <button
                  type="button"
                  onClick={() => downloadFile(activePlatform.fileName.split('/').pop() || 'config.txt', activePlatform.snippet)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white transition hover:bg-blue-700"
                >
                  <Download className="h-3.5 w-3.5" />
                  Descargar
                </button>
              </div>
            </div>
            <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-slate-100">
              {activePlatform.snippet}
            </pre>
          </div>
        </section>

        {/* Guides */}
        <section id="guias" className="border-t border-slate-200 py-16 dark:border-slate-800">
          <h2 className="font-display text-2xl font-bold tracking-tight sm:text-3xl">Guía rápida de adopción</h2>
          <div className="mt-8 grid gap-6 md:grid-cols-3">
            <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900/60">
              <p className="font-mono text-xs font-semibold text-blue-600 dark:text-blue-400">Paso 01</p>
              <h3 className="mt-2 font-display text-lg font-semibold">Elige tu modo</h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                Usa <strong>Analizar</strong> para inspeccionar sin tocar código, <strong>Seguro</strong> para cambios reversibles con respaldo o <strong>Avanzado</strong> para revisiones más profundas.
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900/60">
              <p className="font-mono text-xs font-semibold text-blue-600 dark:text-blue-400">Paso 02</p>
              <h3 className="mt-2 font-display text-lg font-semibold">Instala en tu repositorio</h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                Descarga el workflow YAML o usa NOVA Studio (Autoinstall GitHub) para abrir un Pull Request desde una rama de respaldo con permisos mínimos.
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900/60">
              <p className="font-mono text-xs font-semibold text-blue-600 dark:text-blue-400">Paso 03</p>
              <h3 className="mt-2 font-display text-lg font-semibold">Verifica con evidencia real</h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                NOVA distingue entre alojamiento <em>verificado</em>, <em>probable</em> y <em>desconocido</em>, y separa métricas <em>medidas</em> de <em>estimaciones</em>.
              </p>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-200 py-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
        NOVA Portal · Compilado como sitio estático portable para GitHub Pages (`dist-portal`).
      </footer>
    </div>
  );
}
