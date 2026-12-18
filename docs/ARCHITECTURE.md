# Arquitectura Técnica de NOVA + NOVA TURBO

## 1. Visión General

NOVA separa estrictamente las lecturas públicas de telemetría de las operaciones administrativas y de mutación, ejecutando cada módulo de usuario en subprocesos aislados bajo contratos JSON tipados (`NOVA Bridge`).

```
Browser (React 19 + Vite, Bearer en memoria)
   │
   ├── HTTP/1.1 Express (:3000) ──► Compresión Brotli / Gzip real (zlib)
   └── HTTP/2 TLS ALPN h2 (:3001) ─┘   └─► /preview/* + /api/projects/:id/invoke/:mod
            │
            ├── server/auth.ts       (scrypt + HMAC-SHA256 Bearer + revocación)
            ├── server/security.ts   (confinamiento realpath, anti-symlinks, anti-SSRF con IP pinning)
            ├── server/importer.ts   (ingesta ZIP / carpeta / ruta permitida con límites zip-bomb)
            ├── server/engine.ts     (análisis Python AST, opt Python mismo lenguaje, AST→JS / AST→C++17)
            ├── server/runtime.ts    (workers persistentes LRU + prlimit + Node --permission + Python audit hook)
            ├── server/turbo.ts      (NOVA CACHE, WEB OPTIMIZER WebP/esbuild, Batch Scheduler, Dependency Swapper)
            └── server/db.ts         (SQLite WAL + esquema de módulos, propuestas, trazas y rollback)
```

## 2. Subsistema de Seguridad

- **Autenticación Administrativa (`server/auth.ts`)**:
  - Todas las rutas mutadoras, de consola, diagnóstico, exportación y lectura de archivos locales (`/api/projects/:id/files*`) exigen `Authorization: Bearer <token>`.
  - Soporta `NOVA_ADMIN_PASSCODE` o configuración inicial única (`POST /api/auth/setup`) con hash `crypto.scryptSync` + salt único + `crypto.timingSafeEqual`.
- **Confinamiento de Archivos (`server/security.ts`, `server/importer.ts`)**:
  - `resolveSafePath` valida ausencia de bytes nulos, rechaza symlinks (`lstatSync().isSymbolicLink()`), verifica prefijos sobre `realpathSync` y protege contra escape al crear archivos nuevos validando el ancestro existente.
  - La importación local restringe rutas a `NOVA_IMPORT_ROOT`, `./imports` y `./workspaces`.
  - Los archivos ZIP pasan límites de conteo (`200` archivos), tamaño individual (`2 MB`), tamaño descomprimido acumulado (`16 MB`) y rechazo de entradas symlink (`mode & 0170000 === 0120000`).
- **Aislamiento de Ejecución (`server/runtime.ts`)**:
  - **Python 3**: `prlimit --cpu=10 --fsize=1048576 --nofile=64 --core=0` + `resource.setrlimit(RLIMIT_AS)` + `sys.addaudithook` que bloquea escrituras fuera de memoria, `subprocess`/`os.system` y creación de sockets salientes.
  - **Node.js 22**: `prlimit` + `--max-old-space-size=128 --permission --allow-fs-read=<dir-artefacto>` impidiendo lecturas arbitrarias del sistema y escritura en disco.
  - **C++17 / Rust / Go**: compilación estática `-O3` y ejecución bajo `prlimit` con entorno mínimo (`PATH`, `LANG`, `LC_ALL`).
- **Protección Anti-SSRF (`ssrfSafeHeadProbe`)**:
  - Resuelve DNS previamente, bloquea rangos privados IPv4 (`10/8`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, CGNAT `100.64/10`), IPv6 (`::1`, `fc00::/7`, `fe80::/10`) y direcciones IPv4 embebidas (`::ffff:127.0.0.1`).
  - Fija la IP validada en la petición HTTP/TLS (`lookup` pinning) para impedir *DNS rebinding* y revalida manualmente hasta 5 redirecciones `3xx`.

## 3. Motor AST Multilenguaje (`server/engine.ts`)

1. Analiza el árbol `ast` real del código Python (`ast.parse`).
2. Aplica primero optimizaciones seguras en el mismo lenguaje (por ejemplo, conversión de bucles anidados $O(n \cdot m)$ a conjuntos `set()` $O(n + m)$).
3. Transpila funciones de usuario arbitrarias dinámicamente a ES Modules de Node.js (`to_js`) y código C++17 (`to_cpp`) preservando exactamente las claves de entrada/salida y la semántica de `round()`.
4. Toda candidata atraviesa validación de equivalencia frente al código original (casos estándar, límite y fuzzing) más la guardia de latencia de puente (*Bridge Overhead Guard*).

## 4. NOVA HTTP & NOVA WEB OPTIMIZER

- **HTTP/2 + Brotli/Gzip (`server.ts`)**: El servidor principal negocia `br`/`gzip` con bytes reales medidos en socket (`X-Nova-Raw-Bytes` / `X-Nova-Wire-Bytes`) y levanta un servidor `http2.createSecureServer` paralelo en TLS con ALPN `h2`.
- **Web Optimizer (`server/turbo.ts`)**:
  - Convierte `.png`/`.jpg` a `.webp` usando ImageMagick (`convert`) o `ffmpeg` (conservando el original solo si el WebP no reduce peso), preservando subdirectorios bajo `public-optimized/`.
  - Minifica CSS y JS mediante `esbuild.transformSync` preservando rutas relativas.
  - Reescribe referencias `<img src>` a `.webp`, aplica `fetchpriority="high"` a la primera imagen LCP y `loading="lazy"` al resto, y **omite `defer`** cuando detecta scripts inline dependientes para no alterar el orden de ejecución.
  - Las métricas de carga HTTP (`originalLoadScoreMs`, `optimizedLoadScoreMs`, peticiones iniciales) se obtienen ejecutando descargas HTTP completas reales (`fetchFullPageOverHttp`), nunca por fórmulas fijas.
