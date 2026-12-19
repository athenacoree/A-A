# NOVA & NOVA TURBO

Plataforma de análisis, aceleración determinista y verificación multilenguaje para aplicaciones backend y activos web.

## Requisitos del entorno

- **Node.js 22+** (`--permission` + stripping nativo de TypeScript + `node:http2`)
- **Python 3.11+** (para AST engine y ejecución de módulos Python)
- **g++** (compilación nativa C++17 `-O3`)
- **OpenSSL** (certificado TLS efímero localhost para servidor HTTP/2 `h2`)
- **ImageMagick (`convert`) o `ffmpeg`** (compresión real PNG/JPEG → WebP)
- **Opcionales según host**: `rustc` (Rust), `go` (Go), `pip3` (Python). NOVA sondea `which` en tiempo real y nunca anuncia toolchains ausentes como disponibles.

## Instalación y arranque

```bash
npm ci --legacy-peer-deps
npm run lint
npm run build
npm run build:portal
npm test
npm run dev
```

> Nota: `package-lock.json` se genera y valida con `--legacy-peer-deps` porque `vite@8.4.4` declara `peerOptional esbuild@"^0.27.0 || ^0.28.0"` mientras `package.json` conserva `esbuild@^0.25.0`.

En producción (`NODE_ENV=production`):

```bash
npm run build
npm start
```

El servidor escucha en el puerto `3000` (HTTP/1.1 + UI Vite) y abre un servidor compañero **HTTP/2 (`h2`) TLS** en el puerto `3001` (configurable automáticamente).

## Variables de entorno

Definidas en `.env.example` (sin secretos en código):

- `PORT`: Puerto HTTP principal (por defecto `3000`).
- `NOVA_ADMIN_PASSCODE`: Clave administrativa opcional por variable de entorno. Si se omite, la primera ejecución permite configurarla una sola vez desde `POST /api/auth/setup` (mínimo 8 caracteres, almacenada con hash `scrypt` con salt en SQLite).
- `NOVA_BOOTSTRAP_TOKEN`: Secreto obligatorio para proteger la inicialización del primer administrador cuando no existe `NOVA_ADMIN_PASSCODE` ni `admin_config`. En entornos públicos/remotos sin ninguna de estas variables, `POST /api/auth/setup` queda bloqueado (`403`).
- `NOVA_SESSION_SECRET`: Secreto HMAC para tokens Bearer (si se omite, se genera aleatoriamente en memoria en cada arranque).
- `NOVA_IMPORT_ROOT`: Directorio raíz adicional permitido para importaciones locales por ruta de servidor (además de `./imports` y `./workspaces`).
- `NOVA_ENCRYPTION_KEY`: Clave maestra (recomendado 32 bytes base64/hex) para cifrar tokens en reposo con HKDF-SHA256 + AES-256-GCM. Sin esta variable se usa un respaldo efímero en memoria que se pierde al reiniciar.
- `GITHUB_CLIENT_ID` y `GITHUB_CLIENT_SECRET`: Credenciales **OAuth App** de GitHub (con `redirect_uri` exacto `<APP_URL>/auth/callback`) para NOVA UNIVERSAL AUTOINSTALL. El alcance por defecto para repositorios públicos es `public_repo` (solo solicita `repo` si se activa acceso a repos privados).
- `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY` y `GITHUB_APP_SLUG`: Credenciales **GitHub App**. El servidor solo reporta `authMode: 'github_app'` cuando **ambos** `GITHUB_APP_ID` y `GITHUB_APP_PRIVATE_KEY` están presentes (firma JWT RS256 real y emite tokens de instalación en `/api/github-app/installations/:installationId/token` sin exponer el token al navegador).
- `NOVA_OFFICIAL_REPO` y `NOVA_TEMPLATE_REPO`: Opcionales para origen de fork oficial y plantilla GitHub real (`POST /repos/:template/generate`). Sin `NOVA_TEMPLATE_REPO`, la modalidad `template_new` confirma archivos starter reales (`README.md`, `index.html`, `.nova/config.json` y workflow).
- `NOVA_PORTAL_ORIGINS`: Lista separada por comas de orígenes HTTPS permitidos por CORS en `/api/public-audit/*` (además de `APP_URL` y `https://*.github.io`, sin `Allow-Credentials`).
- `GEMINI_API_KEY`: Opcional; el motor determinista funciona al 100% sin IA.

## Garantías y límites de seguridad

- **Aislamiento por propietario**: `GET /api/projects`, `GET /api/projects/:projectId` y todas las mutaciones exigen autenticación y filtran por `owner_id`. Las conexiones OAuth nunca comparten `'local-admin'`; cada conexión pertenece al administrador autenticado o a `gh:<accountId>`.
- **Confirmación de Autoinstall vinculada al plan**: `POST /api/autoinstall/execute` exige `approvedPlanHash` coincidente con la ficha mostrada, soporta `idempotencyKey` para evitar duplicados, ejecuta la instalación completa también en modo `fork` y verifica vía Contents API la existencia de cada archivo y workflow antes de marcar `installed`.
- **Cadena `audit_chain`**: Es un registro SQLite enlazado por SHA-256 **con detección de alteraciones (tamper-evident)**, **no** inmutabilidad física. Alguien con acceso total de escritura a disco/DB podría recalcular toda la cadena si no se exportan checkpoints externos.
- **Auditoría de sitios externos**: `POST /api/public-audit/site` devuelve un contrato unificado (`totalBytes`, `potentialSavingsBytes`, `warnings`, `hostingTier`, `detectedHost`, `optimizationScope`, `optimizationScopeNote`, `analyzedResources`, `skippedResources`, `failedResources`, `downloadPath`). Cuando optimiza HTML externo, declara explícitamente `optimizationScope: 'html_only'` para no afirmar que toda la página remota fue optimizada.

## NOVA Portal (GitHub Pages)

El portal estático independiente se compila en `dist-portal/` con rutas relativas (`base: './'`):

```bash
npm run build:portal
```

Incluye el generador autónomo de workflows de GitHub Actions, la matriz verificable de 8 plataformas (GitHub Pages, GitHub Actions, Render, Docker, Netlify, Vercel, GitLab CI/CD y Cloudflare Pages) y un conector opcional a una instancia HTTPS de NOVA Studio para auditar URLs públicas con protección anti-SSRF y descarga real del ZIP temporal (TTL 15 min).

## Pruebas automatizadas

```bash
npm test
```

Ejecuta `tests/nova.test.ts` y `tests/phases.test.ts` verificando autenticación, bloqueo bootstrap/público, aislamiento por propietario, anti-SSRF, sandbox (`prlimit`, Python audit hook y Node `--permission`), Brotli/Gzip + HTTP/2 (`h2`), NOVA WEB OPTIMIZER, motor AST de Python a Node/C++17, sustitución/rollback de dependencias, bóveda AES-256-GCM, cadena SHA-256 tamper-evident, GitHub App RS256 JWT + token de instalación, `fork`/`template_new`/`approvedPlanHash`/idempotencia en Autoinstall, 8 plataformas, anti Zip-Slip, escáner ampliado de secretos con limitaciones, benchmark y recuperación de backups SQLite.
