# Security Summary

This corrective audit hardened authentication, owner isolation, GitHub integration fidelity, autoinstall verification, external site auditing transparency, secret scanning coverage, and CI/CD reproducibility across NOVA Studio, NOVA TURBO, NOVA Portal, and NOVA UNIVERSAL AUTOINSTALL without removing any existing functionality or views.

## Fixes Applied

1. **Protected Reads & Owner Isolation**:
   - Protected `GET /api/projects`, `GET /api/projects/:projectId`, `GET /api/projects/:projectId/frontend-diff`, and `GET /api/projects/:projectId/savings` with `requireAdminAuth` and `owner_id` filtering (`getAllProjects(ownerId)`, `getProjectByIdForOwner(projectId, ownerId)`).
   - Scoped all project mutations, file reads, exports, diagnostics, fuzzing, load tests, and console commands by `owner_id`.
   - Public invocation and preview routes allow unauthenticated access only for the seeded demo reference project (`py-commerce-engine` owned by `admin:primary`); all other projects require a matching Bearer owner.
   - Redacted `securityEvents` and `recentNetworkProbes` from unauthenticated `GET /api/overview` responses.
   - Removed the shared `'local-admin'` fallback identity: `getRequestOwnerId()` returns `string | null`, legacy project rows were migrated to `'admin:primary'`, `saveProviderConnection()` rejects `'local-admin'` and empty owners, and OAuth callbacks derive a unique `gh:<accountId>` identity when unauthenticated.
2. **Bootstrap Setup Protection**:
   - Protected first-admin initialization (`POST /api/auth/setup`) with `NOVA_BOOTSTRAP_TOKEN` (verified via constant-time hash comparison), minimum 8-character password enforcement, and automatic lock (`403`) on public/remote deployments when neither `NOVA_ADMIN_PASSCODE` nor `NOVA_BOOTSTRAP_TOKEN` is configured.
3. **OAuth App vs. GitHub App Separation**:
   - Reduced default OAuth scope for public repositories from `repo` to `public_repo`.
   - Prevented reporting `authMode: 'github_app'` when `GITHUB_APP_PRIVATE_KEY` is missing (returns `githubAppPartialWarning`).
   - Implemented real GitHub App RS256 JWT signing (`crypto.sign`) and server-side installation token issuance (`GET /api/github-app/installations` and `POST /api/github-app/installations/:installationId/token`) that stores the token encrypted in the vault without returning the raw token to the frontend.
4. **Hardened Autoinstall Execution**:
   - Added cryptographic confirmation binding (`approvedPlanHash` verified against `computePlanHash(plan)`), `idempotencyKey` deduplication against `operation_records`, and granular `stageLog` persistence.
   - Fixed `fork` mode to wait for the base ref, create backup and install branches, write and verify every file + workflow via GitHub Contents API, and open a Pull Request.
   - Updated `template_new` to use `POST /repos/:template/generate` when `NOVA_TEMPLATE_REPO` (or `templateRepo`) is configured, or commit real starter files (`README.md`, `index.html`, `.nova/config.json`, workflow) when no template repository is set.
5. **Unified NOVA Portal & External Audit Contract**:
   - Unified `POST /api/public-audit/site` response with `portal/PortalApp.tsx` (`totalBytes`, `potentialSavingsBytes`, `warnings`, `hostingTier`, `detectedHost`, `optimizationScope`, `optimizationScopeNote`, `analyzedResources`, `skippedResources`, `failedResources`, `downloadPath`).
   - Added scoped CORS on `/api/public-audit/*` allowing `APP_URL`, `NOVA_PORTAL_ORIGINS`, and `https://*.github.io` without `Access-Control-Allow-Credentials`.
   - Explicitly marked external HTML optimization as `optimizationScope: 'html_only'` and listed analyzed, skipped, and failed subresources with bounded anti-SSRF fetching.
6. **Benchmarks, Secret Scanner & Audit Chain Honesty**:
   - Expanded `POST /api/benchmarks/run` to default to 15 samples (5–50 configurable) with selectable targets (`overview`, `project_module`, `preview_original`, `preview_optimized`).
   - Expanded `scanTextForSecrets()` from 4 to 9 patterns with explicit per-pattern limitations returned in `buildSecurityMonitorSnapshot()`.
   - Clarified in code, UI, and documentation that `audit_chain` is a tamper-evident hash-chained SQLite log (**not** hardware-immutable).
   - Added path confinement (`BACKUPS_DIR + path.sep`) in `verifyBackupRecovery()`.
7. **Reproducible CI/CD**:
   - Generated `package-lock.json` and validated `npm ci --legacy-peer-deps --dry-run` (required because `vite@8.4.4` declares `peerOptional esbuild@"^0.27.0 || ^0.28.0"` while `package.json` pins `esbuild@^0.25.0`).
   - Updated `.github/workflows/ci.yml` and `.github/workflows/deploy-portal.yml` accordingly and ran read-only `npm audit --omit=dev` (0 vulnerabilities).

## PoC Verification

- `GET /api/projects` without Bearer token -> `401 Unauthorized` (verified in `tests/nova.test.ts` and live smoke test).
- `GET /api/projects/py-commerce-engine` without Bearer token -> `401 Unauthorized`.
- `GET /api/overview` without Bearer token -> `200 OK` with `securityEvents: []`.
- `POST /api/auth/setup` with `NODE_ENV=production` and no `NOVA_BOOTSTRAP_TOKEN` / `NOVA_ADMIN_PASSCODE` -> `403 Forbidden`.
- `POST /api/auth/setup` with wrong `bootstrapToken` -> `403 Forbidden`; with password shorter than 8 chars -> `400 Bad Request`; with valid token and 8+ chars -> `201 Created`; second attempt -> `409 Conflict`.
- `saveProviderConnection({ ownerId: 'local-admin', ... })` -> throws error rejecting shared identity.
- `getGithubOAuthConfigStatus()` with `GITHUB_APP_ID` only -> `githubAppReady: false`, `authMode !== 'github_app'`, warning populated.
- `createGithubAppJwt()` with ephemeral RSA-2048 key -> verified RS256 signature via `crypto.verify()`.
- `executeAutoinstallPlan()` with mismatched `approvedPlanHash` -> rejected; with valid hash + `idempotencyKey` replay -> returns original `operationId` with zero duplicate writes; `fork` mode writes and verifies files via Contents API and opens PR.
- `scanTextForSecrets()` -> detects expanded patterns and returns explicit limitations; `buildSecurityMonitorSnapshot()` states `NO inmutabilidad`.
- `createSystemBackup()` + `verifyBackupRecovery()` -> `integrityCheck: 'ok'`, `checksumMatch: true`, `chainValid: true`.
- Full automated suite (`tests/nova.test.ts` and `tests/phases.test.ts`), `npm run lint`, `npm run build`, and `npm run build:portal` executed and verified.
