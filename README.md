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
npm ci
npm run lint
npm run build
npm test
npm run dev
```

En producción (`NODE_ENV=production`):

```bash
npm run build
npm start
```

El servidor escucha en el puerto `3000` (HTTP/1.1 + UI Vite) y abre un servidor compañero **HTTP/2 (`h2`) TLS** en el puerto `3001` (configurable automáticamente).

## Variables de entorno

Definidas en `.env.example` (sin secretos en código):

- `PORT`: Puerto HTTP principal (por defecto `3000`).
- `NOVA_ADMIN_PASSCODE`: Clave administrativa opcional por variable de entorno. Si se omite, la primera ejecución permite configurarla una sola vez desde `POST /api/auth/setup` (almacenada con hash `scrypt` con salt en SQLite).
- `NOVA_SESSION_SECRET`: Secreto HMAC para tokens Bearer (si se omite, se genera aleatoriamente en memoria en cada arranque).
- `NOVA_IMPORT_ROOT`: Directorio raíz adicional permitido para importaciones locales por ruta de servidor (además de `./imports` y `./workspaces`).
- `NOVA_ENCRYPTION_KEY`: Clave maestra (recomendado 32 bytes base64/hex) para cifrar tokens en reposo con HKDF-SHA256 + AES-256-GCM. Sin esta variable se usa un respaldo efímero en memoria que se pierde al reiniciar.
- `GITHUB_CLIENT_ID` y `GITHUB_CLIENT_SECRET`: Credenciales OAuth de GitHub (con `redirect_uri` exacto `<APP_URL>/auth/callback`) para NOVA UNIVERSAL AUTOINSTALL.
- `GITHUB_APP_ID`, `GITHUB_APP_SLUG` y `NOVA_OFFICIAL_REPO`: Opcionales para integración GitHub App y origen de fork oficial.
- `GEMINI_API_KEY`: Opcional; el motor determinista funciona al 100% sin IA.

## NOVA Portal (GitHub Pages)

El portal estático independiente se compila en `dist-portal/` con rutas relativas (`base: './'`):

```bash
npm run build:portal
```

Incluye el generador autónomo de workflows de GitHub Actions, la matriz verificable de 8 plataformas (GitHub Pages, GitHub Actions, Render, Docker, Netlify, Vercel, GitLab CI/CD y Cloudflare Pages) y un conector opcional a una instancia HTTPS de NOVA Studio para auditar URLs públicas con protección anti-SSRF.

## Pruebas automatizadas

```bash
npm test
```

Ejecuta `tests/nova.test.ts` y `tests/phases.test.ts` verificando:
1. Autenticación administrativa (`401` sin token, claim inicial `scrypt`, login, revocación en `/api/auth/logout`).
2. Protección Anti-SSRF (IPs privadas/metadatos/CGNAT, IPv4-mapped IPv6, redirecciones HTTP y DNS rebinding).
3. Confinamiento de rutas, bloqueo de symlinks y lista blanca de importación local.
4. Aislamiento de sandbox (`prlimit`, `sys.addaudithook` en Python y `--permission` en Node 22).
5. Compresión real **Brotli (`br`) / Gzip** y multiplexación **HTTP/2 (`h2`)**.
6. **NOVA WEB OPTIMIZER**: conversión real PNG → WebP, preservación de subdirectorios y orden de `<script>` cuando existen scripts inline dependientes.
7. Motor AST de Python: transpilación dinámica a Node.js ESM y C++17 `-O3` con validación de equivalencia frente al contrato original.
8. Sustitución y rollback real en `requirements.txt` / `package.json`.
9. Bóveda HKDF-SHA256 + AES-256-GCM, cadena `audit_chain` SHA-256, aislamiento por `owner_id`, matriz de permisos GitHub OAuth, autodetección de alojamiento en 3 niveles (`verificado`, `probable`, `desconocido`), validación sintáctica de las 8 plataformas, anti Zip-Slip, respaldos SQLite con verificación de recuperación y tareas de automatización.
