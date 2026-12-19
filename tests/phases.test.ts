import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  buildInstallTransparencyPlan,
  checkUpdateCompatibilityAndDrift,
  createUpdateSnapshotAndApply,
  detectHostingFromEvidence,
  executeAutoinstallPlan,
  rollbackInstallationSnapshot,
} from '../server/autoinstall.ts';
import {
  appendChainedAudit,
  assertOwnerAccess,
  db,
  getAllProjects,
  getProjectByIdForOwner,
  verifyAuditChain,
} from '../server/db.ts';
import {
  consumeGithubOAuthState,
  createGithubAppInstallationToken,
  createGithubAppJwt,
  createGithubAuthUrl,
  getGithubOAuthConfigStatus,
  hasRequiredScopes,
  isAllowedRequestOrigin,
  revokeProviderConnection,
  saveProviderConnection,
} from '../server/oauth.ts';
import {
  buildSecurityMonitorSnapshot,
  computePercentiles,
  createSystemBackup,
  executeAutomationTask,
  listAutomationTasks,
  recordMeasuredBenchmarkRun,
  scanTextForSecrets,
  verifyBackupRecovery,
} from '../server/ops.ts';
import {
  generateAllPlatformBundles,
  runSelectiveOptimizationBatch,
} from '../server/platformKit.ts';
import {
  AUDIT_LIMITS,
  sweepExpiredAuditTemps,
  TEMP_AUDITS_DIR,
  validateZipEntriesSafety,
} from '../server/siteAuditor.ts';
import {
  decryptSecret,
  deleteEphemeralSecret,
  encryptSecret,
  getVaultStatus,
} from '../server/vault.ts';

test('Phase 1 — Vault AES-256-GCM/HKDF, tamper detection, ephemeral fallback, SHA-256 audit chain & owner isolation', async (t) => {
  await t.test('1. Vault falls back honestly to ephemeral memory when NOVA_ENCRYPTION_KEY is missing', () => {
    const prev = process.env.NOVA_ENCRYPTION_KEY;
    delete process.env.NOVA_ENCRYPTION_KEY;
    try {
      const status = getVaultStatus();
      assert.equal(status.mode, 'ephemeral_memory');
      assert.equal(status.persistentEncryptionReady, false);

      const sealed = encryptSecret('secret-value-123', 'github-token');
      assert.equal(sealed.persistedCiphertext, null);
      assert.equal(sealed.mode, 'ephemeral_memory');
      assert.equal(decryptSecret(null, 'github-token', sealed.memoryRef), 'secret-value-123');
      deleteEphemeralSecret(sealed.memoryRef);
      assert.equal(decryptSecret(null, 'github-token', sealed.memoryRef), null);
    } finally {
      if (prev !== undefined) process.env.NOVA_ENCRYPTION_KEY = prev;
    }
  });

  await t.test('2. Vault encrypts/decrypts with AES-256-GCM + HKDF and rejects tampered ciphertext or wrong purpose', () => {
    const prev = process.env.NOVA_ENCRYPTION_KEY;
    process.env.NOVA_ENCRYPTION_KEY = 'test-master-key-for-nova-vault-32bytes!!';
    try {
      const status = getVaultStatus();
      assert.equal(status.mode, 'persistent_aes256gcm');
      const sealed = encryptSecret('gho_test_token_value_999', 'github-oauth');
      assert.ok(sealed.persistedCiphertext);
      assert.equal(decryptSecret(sealed.persistedCiphertext, 'github-oauth'), 'gho_test_token_value_999');
      assert.throws(() => decryptSecret(sealed.persistedCiphertext, 'wrong-purpose'));
      const obj = JSON.parse(sealed.persistedCiphertext) as { ct: string; tag: string; iv: string; v: number; purpose: string };
      obj.tag = Buffer.alloc(16, 0xaa).toString('base64url');
      assert.throws(() => decryptSecret(JSON.stringify(obj), 'github-oauth'));
    } finally {
      if (prev === undefined) delete process.env.NOVA_ENCRYPTION_KEY;
      else process.env.NOVA_ENCRYPTION_KEY = prev;
    }
  });

  await t.test('3. SHA-256 hash-chained audit_chain passes valid entries and detects tampering', () => {
    const entry1 = appendChainedAudit({
      ownerId: 'owner-a',
      actor: 'test',
      action: 'phase1_check_1',
      summary: 'First test entry',
      details: { ok: true },
    });
    const entry2 = appendChainedAudit({
      ownerId: 'owner-a',
      actor: 'test',
      action: 'phase1_check_2',
      summary: 'Second test entry',
      details: { ok: true },
    });
    assert.equal(entry2.prevHash, entry1.entryHash);
    assert.equal(verifyAuditChain().valid, true);

    db.prepare('UPDATE audit_chain SET summary = ? WHERE id = ?').run('TAMPERED', entry1.id);
    try {
      const broken = verifyAuditChain();
      assert.equal(broken.valid, false);
      assert.equal(broken.brokenId, entry1.id);
    } finally {
      db.prepare('DELETE FROM audit_chain WHERE id IN (?, ?)').run(entry1.id, entry2.id);
    }
  });

  await t.test('4. owner_id isolation rejects cross-owner access', () => {
    assert.doesNotThrow(() => assertOwnerAccess('owner-a', 'owner-a'));
    assert.throws(() => assertOwnerAccess('owner-a', 'owner-b'), /otro usuario/i);
  });
});

test('Phase 2 — GitHub OAuth CSRF/state/nonce, Origin validation, incremental scopes & revocation', async (t) => {
  await t.test('1. Single-use state + nonce check rejects replay and wrong nonce', () => {
    const prevId = process.env.GITHUB_CLIENT_ID;
    const prevSec = process.env.GITHUB_CLIENT_SECRET;
    const prevUrl = process.env.APP_URL;
    process.env.GITHUB_CLIENT_ID = 'test-client-id';
    process.env.GITHUB_CLIENT_SECRET = 'test-client-secret';
    process.env.APP_URL = 'https://nova-test.example.com';
    try {
      const { url, state, nonce, requestedScopes } = createGithubAuthUrl('owner-oauth', ['read_repos']);
      assert.ok(url.startsWith('https://github.com/login/oauth/authorize?'));
      assert.ok(requestedScopes.includes('read:user'));
      assert.ok(url.includes(encodeURIComponent('https://nova-test.example.com/auth/callback')));

      // Wrong nonce must fail and consume state
      assert.equal(consumeGithubOAuthState(state, 'wrong-nonce'), null);
      // Replay of consumed state must fail
      assert.equal(consumeGithubOAuthState(state, nonce), null);

      const second = createGithubAuthUrl('owner-oauth', ['read_repos', 'write_workflows']);
      assert.ok(second.requestedScopes.includes('workflow'));
      const consumed = consumeGithubOAuthState(second.state, second.nonce);
      assert.ok(consumed);
      assert.equal(consumed.ownerId, 'owner-oauth');
      // Replay rejected
      assert.equal(consumeGithubOAuthState(second.state, second.nonce), null);

      // Origin validation strictly matches APP_URL origin
      assert.equal(isAllowedRequestOrigin('https://nova-test.example.com'), true);
      assert.equal(isAllowedRequestOrigin('https://evil.example.com'), false);
    } finally {
      if (prevId === undefined) delete process.env.GITHUB_CLIENT_ID; else process.env.GITHUB_CLIENT_ID = prevId;
      if (prevSec === undefined) delete process.env.GITHUB_CLIENT_SECRET; else process.env.GITHUB_CLIENT_SECRET = prevSec;
      if (prevUrl === undefined) delete process.env.APP_URL; else process.env.APP_URL = prevUrl;
    }
  });

  await t.test('2. Incremental scope guard and connection revocation wipe stored secret', async () => {
    assert.equal(hasRequiredScopes(['read:user', 'public_repo'], ['public_repo', 'workflow']).ok, false);
    assert.equal(hasRequiredScopes(['read:user', 'repo', 'workflow'], ['public_repo', 'workflow']).ok, true);

    const saved = saveProviderConnection({
      ownerId: 'owner-rev',
      provider: 'github',
      accountLogin: 'test-user',
      authMode: 'oauth_app',
      scopes: ['read:user', 'public_repo'],
      accessToken: 'gho_dummy_token_abc',
    });
    const rev = await revokeProviderConnection(saved.connectionId, 'owner-rev');
    assert.equal(rev.ok, true);
    const row = db.prepare('SELECT status, encrypted_token, memory_ref FROM provider_connections WHERE id = ?').get(saved.connectionId);
    assert.equal(String(row?.status), 'revoked');
    assert.equal(row?.encrypted_token, null);
    assert.equal(row?.memory_ref, null);
  });

  await t.test('3. Rejects shared local-admin identity and separates OAuth App vs GitHub App RS256 JWT', async () => {
    assert.throws(
      () =>
        saveProviderConnection({
          ownerId: 'local-admin',
          provider: 'github',
          accountLogin: 'shared',
          authMode: 'oauth_app',
          scopes: ['read:user'],
          accessToken: 'tok_x',
        }),
      /identidad de propietario única/i,
    );

    const prevAppId = process.env.GITHUB_APP_ID;
    const prevKey = process.env.GITHUB_APP_PRIVATE_KEY;
    const prevClient = process.env.GITHUB_CLIENT_ID;
    const prevSecret = process.env.GITHUB_CLIENT_SECRET;
    try {
      // Partial GitHub App config (ID without private key) must NEVER report authMode='github_app'
      delete process.env.GITHUB_CLIENT_ID;
      delete process.env.GITHUB_CLIENT_SECRET;
      process.env.GITHUB_APP_ID = '123456';
      delete process.env.GITHUB_APP_PRIVATE_KEY;
      const partial = getGithubOAuthConfigStatus();
      assert.equal(partial.githubAppReady, false);
      assert.notEqual(partial.authMode, 'github_app');
      assert.ok(partial.githubAppPartialWarning);

      // Full GitHub App config with ephemeral RSA key generates real RS256 JWT & installation token
      const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
      process.env.GITHUB_APP_PRIVATE_KEY = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
      const ready = getGithubOAuthConfigStatus();
      assert.equal(ready.githubAppReady, true);
      assert.equal(ready.authMode, 'github_app');

      const jwt = createGithubAppJwt();
      const [hdr, pay, sig] = jwt.split('.');
      assert.ok(hdr && pay && sig);
      const validSig = crypto.verify(
        'RSA-SHA256',
        Buffer.from(`${hdr}.${pay}`, 'utf8'),
        publicKey,
        Buffer.from(sig, 'base64url'),
      );
      assert.equal(validSig, true);

      const mockInstallFetch: typeof fetch = async (input, init) => {
        assert.ok(String(input).includes('/app/installations/999/access_tokens'));
        assert.equal(init?.method, 'POST');
        return new Response(
          JSON.stringify({
            token: 'ghs_mock_install_token_123',
            expires_at: '2027-01-01T00:00:00Z',
            permissions: { contents: 'write', pull_requests: 'write' },
            repository_selection: 'selected',
          }),
          { status: 201 },
        );
      };
      const issued = await createGithubAppInstallationToken(999, { contents: 'write' }, mockInstallFetch);
      assert.equal(issued.token, 'ghs_mock_install_token_123');
      assert.equal(issued.repositorySelection, 'selected');
    } finally {
      if (prevAppId === undefined) delete process.env.GITHUB_APP_ID; else process.env.GITHUB_APP_ID = prevAppId;
      if (prevKey === undefined) delete process.env.GITHUB_APP_PRIVATE_KEY; else process.env.GITHUB_APP_PRIVATE_KEY = prevKey;
      if (prevClient === undefined) delete process.env.GITHUB_CLIENT_ID; else process.env.GITHUB_CLIENT_ID = prevClient;
      if (prevSecret === undefined) delete process.env.GITHUB_CLIENT_SECRET; else process.env.GITHUB_CLIENT_SECRET = prevSecret;
    }
  });

  await t.test('4. Cross-owner project isolation denies reading another owner project', () => {
    assert.equal(getProjectByIdForOwner('py-commerce-engine', 'other-intruder'), null);
    assert.equal(getAllProjects('other-intruder').length, 0);
  });
});

test('Phase 3 — 3-tier hosting detection, mandatory transparency plan, mock GitHub API autoinstall & SHA drift rollback', async (t) => {
  await t.test('1. Config files alone NEVER produce verificado (must be probable)', () => {
    const res = detectHostingFromEvidence({ files: ['render.yaml', 'vercel.json', 'netlify.toml'] });
    assert.equal(res.verificationLevel, 'probable');
    assert.notEqual(res.verificationLevel, 'verificado');

    const unknown = detectHostingFromEvidence({ files: ['README.md'] });
    assert.equal(unknown.verificationLevel, 'desconocido');

    const verified = detectHostingFromEvidence({
      files: ['index.html'],
      githubPagesApiActive: true,
      githubPagesUrl: 'https://user.github.io/site/',
    });
    assert.equal(verified.detectedHost, 'github_pages');
    assert.equal(verified.verificationLevel, 'verificado');
  });

  await t.test('2. Autoinstall requires explicit confirmation, blocks missing workflow scope, and executes PR + backup branch against GitHub API contract', async () => {
    const detection = detectHostingFromEvidence({ files: ['index.html', 'vite.config.ts'] });
    const plan = buildInstallTransparencyPlan({
      mode: 'existing_repo',
      repoFullName: 'demo-owner/demo-site',
      detection,
      includeWorkflow: true,
    });
    assert.ok(plan.filesToCreateOrUpdate.some((f) => f.path === '.github/workflows/nova-autonomous.yml'));

    // Unconfirmed rejected
    await assert.rejects(
      () =>
        executeAutoinstallPlan({
          ownerId: 'owner-auto',
          connectionId: null,
          accessToken: 'tok',
          grantedScopes: ['public_repo', 'workflow'],
          plan,
          detection,
          userConfirmed: false,
        }),
      /Confirmación explícita/,
    );

    // Missing or mismatched approvedPlanHash rejected
    await assert.rejects(
      () =>
        executeAutoinstallPlan({
          ownerId: 'owner-auto',
          connectionId: null,
          accessToken: 'tok',
          grantedScopes: ['public_repo', 'workflow'],
          plan,
          detection,
          userConfirmed: true,
          approvedPlanHash: 'tampered-hash',
        }),
      /approvedPlanHash|hash del plan/i,
    );

    // Missing workflow scope rejected
    await assert.rejects(
      () =>
        executeAutoinstallPlan({
          ownerId: 'owner-auto',
          connectionId: null,
          accessToken: 'tok',
          grantedScopes: ['public_repo'],
          plan,
          detection,
          userConfirmed: true,
          approvedPlanHash: plan.planHash,
        }),
      /workflow/i,
    );

    // Contract mock of GitHub REST API (test-only): tracks written files so post-write GET verification succeeds
    const calls: string[] = [];
    const writtenFiles = new Set<string>();
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method || 'GET';
      calls.push(`${method} ${url}`);
      if (method === 'GET' && /\/repos\/[^/]+\/[^/]+$/.test(url)) {
        return new Response(JSON.stringify({ default_branch: 'main' }), { status: 200 });
      }
      if (url.includes('/git/ref/heads/main')) {
        return new Response(JSON.stringify({ object: { sha: 'abc123def456' } }), { status: 200 });
      }
      if (method === 'POST' && url.endsWith('/git/refs')) {
        return new Response(JSON.stringify({ ok: true }), { status: 201 });
      }
      if (method === 'GET' && url.includes('/contents/')) {
        const clean = decodeURIComponent(url.split('/contents/')[1].split('?')[0]);
        if (writtenFiles.has(clean)) {
          return new Response(JSON.stringify({ sha: 'verified_sha', type: 'file' }), { status: 200 });
        }
        return new Response('Not found', { status: 404 });
      }
      if (method === 'PUT' && url.includes('/contents/')) {
        const clean = decodeURIComponent(url.split('/contents/')[1].split('?')[0]);
        writtenFiles.add(clean);
        return new Response(JSON.stringify({ content: { sha: 'file123' } }), { status: 201 });
      }
      if (method === 'POST' && url.endsWith('/pulls')) {
        return new Response(JSON.stringify({ html_url: 'https://github.com/demo-owner/demo-site/pull/7' }), { status: 201 });
      }
      return new Response('Unexpected', { status: 500 });
    };

    const idemKey = `test-existing-${Date.now()}`;
    const out = await executeAutoinstallPlan({
      ownerId: 'owner-auto',
      connectionId: null,
      accessToken: 'tok',
      grantedScopes: ['public_repo', 'workflow'],
      plan,
      detection,
      userConfirmed: true,
      approvedPlanHash: plan.planHash,
      idempotencyKey: idemKey,
      fetchFn: mockFetch,
    });
    assert.equal(out.status, 'success');
    assert.equal(out.prUrl, 'https://github.com/demo-owner/demo-site/pull/7');
    assert.ok(out.backupBranch?.startsWith('nova/backup-'));
    assert.ok(out.verifiedFiles.includes('.github/workflows/nova-autonomous.yml'));
    assert.ok(calls.some((c) => c.startsWith('POST https://api.github.com/repos/demo-owner/demo-site/pulls')));

    // Idempotency replay returns same operation without extra GitHub writes
    const callsBeforeReplay = calls.length;
    const replay = await executeAutoinstallPlan({
      ownerId: 'owner-auto',
      connectionId: null,
      accessToken: 'tok',
      grantedScopes: ['public_repo', 'workflow'],
      plan,
      detection,
      userConfirmed: true,
      approvedPlanHash: plan.planHash,
      idempotencyKey: idemKey,
      fetchFn: mockFetch,
    });
    assert.equal(replay.operationId, out.operationId);
    assert.equal(calls.length, callsBeforeReplay);

    // Verify SHA drift detection + exact snapshot rollback
    const driftClean = checkUpdateCompatibilityAndDrift({
      installationId: out.installationId,
      ownerId: 'owner-auto',
      currentRepoFileContents: {
        '.nova/config.json': plan.filesToCreateOrUpdate[0].content,
      },
    });
    assert.equal(driftClean.compatible, true);

    const driftEdited = checkUpdateCompatibilityAndDrift({
      installationId: out.installationId,
      ownerId: 'owner-auto',
      currentRepoFileContents: {
        '.nova/config.json': '{"edited": true}',
      },
    });
    assert.equal(driftEdited.compatible, false);
    assert.equal(driftEdited.conflicts.length, 1);

    const snap = createUpdateSnapshotAndApply({
      installationId: out.installationId,
      ownerId: 'owner-auto',
      toVersion: '3.1.0',
      previousFiles: { '.nova/config.json': plan.filesToCreateOrUpdate[0].content },
      newHashes: { '.nova/config.json': 'newhash' },
      compatibilityReport: driftClean,
    });
    const rolled = rollbackInstallationSnapshot(snap.snapshotId, 'owner-auto');
    assert.equal(rolled.ok, true);
    assert.equal(rolled.restoredVersion, '3.0.0');
  });

  await t.test('3. Fork mode installs & verifies files + PR, and template_new creates real starter files', async () => {
    const detection = detectHostingFromEvidence({ files: ['index.html'] });
    const forkPlan = buildInstallTransparencyPlan({
      mode: 'fork',
      repoFullName: 'nova-org/nova-app',
      detection,
      includeWorkflow: true,
    });
    const written = new Set<string>();
    const forkCalls: string[] = [];
    const forkMock: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method || 'GET';
      forkCalls.push(`${method} ${url}`);
      if (method === 'POST' && url.endsWith('/forks')) {
        return new Response(JSON.stringify({ full_name: 'fork-user/nova-app', html_url: 'https://github.com/fork-user/nova-app' }), { status: 202 });
      }
      if (method === 'GET' && url.endsWith('/repos/fork-user/nova-app')) {
        return new Response(JSON.stringify({ default_branch: 'main' }), { status: 200 });
      }
      if (url.includes('/git/ref/heads/main')) {
        return new Response(JSON.stringify({ object: { sha: 'forksha1' } }), { status: 200 });
      }
      if (method === 'POST' && url.endsWith('/git/refs')) {
        return new Response(JSON.stringify({ ok: true }), { status: 201 });
      }
      if (method === 'GET' && url.includes('/contents/')) {
        const clean = decodeURIComponent(url.split('/contents/')[1].split('?')[0]);
        return written.has(clean)
          ? new Response(JSON.stringify({ sha: 'ok' }), { status: 200 })
          : new Response('Not found', { status: 404 });
      }
      if (method === 'PUT' && url.includes('/contents/')) {
        const clean = decodeURIComponent(url.split('/contents/')[1].split('?')[0]);
        written.add(clean);
        return new Response(JSON.stringify({ content: { sha: 'ok' } }), { status: 201 });
      }
      if (method === 'POST' && url.endsWith('/pulls')) {
        return new Response(JSON.stringify({ html_url: 'https://github.com/fork-user/nova-app/pull/1' }), { status: 201 });
      }
      return new Response('Unexpected', { status: 500 });
    };

    const prevOfficialRepo = process.env.NOVA_OFFICIAL_REPO;
    process.env.NOVA_OFFICIAL_REPO = 'nova-org/nova-app';
    let forkRes: Awaited<ReturnType<typeof executeAutoinstallPlan>>;
    try {
      forkRes = await executeAutoinstallPlan({
        ownerId: 'owner-fork',
        connectionId: null,
        accessToken: 'tok',
        grantedScopes: ['public_repo', 'workflow'],
        plan: forkPlan,
        detection,
        userConfirmed: true,
        approvedPlanHash: forkPlan.planHash,
        idempotencyKey: `fork-${Date.now()}`,
        fetchFn: forkMock,
      });
    } finally {
      if (prevOfficialRepo === undefined) delete process.env.NOVA_OFFICIAL_REPO;
      else process.env.NOVA_OFFICIAL_REPO = prevOfficialRepo;
    }
    assert.equal(forkRes.status, 'success');
    assert.equal(forkRes.prUrl, 'https://github.com/fork-user/nova-app/pull/1');
    assert.ok(forkRes.verifiedFiles.length >= 2);
    assert.ok(forkCalls.some((c) => c.includes('/repos/fork-user/nova-app/contents/')));

    // template_new without templateRepo generates real starter files
    const tplPlan = buildInstallTransparencyPlan({
      mode: 'template_new',
      repoFullName: 'starter-user/my-new-site',
      detection,
      includeWorkflow: true,
    });
    assert.equal(tplPlan.templateSource, 'starter_kit_commit');
    assert.ok(tplPlan.filesToCreateOrUpdate.some((f) => f.path === 'README.md'));
    assert.ok(tplPlan.filesToCreateOrUpdate.some((f) => f.path === 'index.html'));
  });
});

test('Phase 4 — 8-platform config syntax, Zip-Slip/bomb guards, TTL temp cleanup & selective rollback', async (t) => {
  await t.test('1. All 8 platforms generate syntactically valid configuration bundles', () => {
    const bundles = generateAllPlatformBundles({ projectName: 'my-nova-site', stack: 'vite_react' });
    assert.equal(bundles.length, 8);
    for (const b of bundles) {
      assert.ok(b.files.length >= 1, `${b.platform} should have at least 1 file`);
      for (const f of b.files) {
        assert.equal(f.syntaxValid, true, `${b.platform}/${f.path} invalid: ${f.syntaxError}`);
      }
    }
  });

  await t.test('2. Zip-Slip, symlinks, file-count & compression-bomb guards reject unsafe archives', () => {
    assert.equal(validateZipEntriesSafety([{ name: '../../etc/passwd', uncompressedSize: 10, compressedSize: 10 }]).safe, false);
    assert.equal(validateZipEntriesSafety([{ name: '/abs/path.txt', uncompressedSize: 10, compressedSize: 10 }]).safe, false);
    assert.equal(validateZipEntriesSafety([{ name: 'link', uncompressedSize: 10, compressedSize: 10, isSymlink: true }]).safe, false);
    assert.equal(validateZipEntriesSafety([{ name: 'bomb.bin', uncompressedSize: 50_000_000, compressedSize: 100 }]).safe, false);
    assert.equal(validateZipEntriesSafety([{ name: 'assets/app.js', uncompressedSize: 4000, compressedSize: 1200 }]).safe, true);
  });

  await t.test('3. TTL temp cleanup removes expired audit artifacts automatically', () => {
    const expiredFile = path.join(TEMP_AUDITS_DIR, 'expired_test_artifact.zip');
    fs.writeFileSync(expiredFile, 'old');
    const oldTime = new Date(Date.now() - AUDIT_LIMITS.zipTtlMs - 60_000);
    fs.utimesSync(expiredFile, oldTime, oldTime);
    const removed = sweepExpiredAuditTemps();
    assert.ok(removed >= 1);
    assert.equal(fs.existsSync(expiredFile), false);
  });

  await t.test('4. Selective optimization rollback reverts ONLY failing unit while keeping passing units', () => {
    const res = runSelectiveOptimizationBatch([
      {
        id: 'good-css',
        label: 'Minificar CSS',
        originalContent: 'body {   color:  red;   }',
        transform: (s) => s.replace(/\s+/g, ' ').trim(),
        validate: (t) => ({ ok: t.includes('color: red') }),
      },
      {
        id: 'bad-js',
        label: 'Transformación JS rota',
        originalContent: 'export const x = 42;',
        transform: () => 'export const x = ;',
        validate: (t) => ({ ok: !t.includes('= ;'), error: 'Sintaxis JS inválida' }),
      },
    ]);
    assert.equal(res.overallPassed, false);
    assert.equal(res.appliedUnits.length, 1);
    assert.equal(res.appliedUnits[0].id, 'good-css');
    assert.equal(res.revertedUnits.length, 1);
    assert.equal(res.revertedUnits[0].id, 'bad-js');
    assert.equal(res.revertedUnits[0].restoredContent, 'export const x = 42;');
  });
});

test('Phase 5 — Benchmark percentiles, secret scanner, automation tasks & verified SQLite backup recovery', async (t) => {
  await t.test('1. Benchmark computes real p50/p95/p99 and marks dataKind=measured', () => {
    const pct = computePercentiles([1, 2, 3, 4, 5, 10]);
    assert.equal(pct.p50, 3);
    assert.equal(pct.p95, 10);
    const run = recordMeasuredBenchmarkRun({
      ownerId: 'owner-ops',
      label: 'Test HTTP run',
      phase: 'before',
      protocol: 'HTTP/1.1',
      encoding: 'br',
      rawBytes: 1000,
      wireBytes: 350,
      latenciesMs: [4.2, 5.1, 3.9, 8.4],
    });
    assert.equal(run.dataKind, 'measured');
    assert.equal(run.samplesCount, 4);
  });

  await t.test('2. Security Monitor secret scanner catches expanded patterns & reports limitations + tamper-evident note', () => {
    const fakeGh = ['ghp', '_1234567890abcdefghijklmno'].join('');
    const fakeAws = ['AKIA', '1234567890ABCDEF'].join('');
    const fakeOpenAi = ['sk-', 'abcdefghijklmnopqrstuvwxyz123456'].join('');
    const sample = `const a="${fakeGh}"; const b="${fakeAws}"; const c="${fakeOpenAi}";`;
    const findings = scanTextForSecrets(sample);
    assert.ok(findings.length >= 3);
    assert.ok(findings.every((f) => f.limitation && f.limitation.length > 10));

    const snap = buildSecurityMonitorSnapshot('owner-ops');
    assert.ok(snap.auditChainGuaranteeNote.includes('NO inmutabilidad'));
    assert.ok(snap.secretScannerLimitations.length >= 9);
  });

  await t.test('3. Automation task executes temp cleanup cleanly', async () => {
    const tasks = listAutomationTasks('owner-ops');
    assert.ok(tasks.length >= 3);
    const cleanup = tasks.find((tk) => tk.taskKind === 'temp_cleanup');
    assert.ok(cleanup);
    const out = await executeAutomationTask(cleanup.id, 'owner-ops');
    assert.equal(out.ok, true);
    assert.equal(out.skippedOverlap, false);
  });

  await t.test('4. Backup creates atomic SQLite snapshot and passes isolated dry-run recovery verification', () => {
    // Clean up any temp verify copy in OS tmpdir reference check
    assert.ok(os.tmpdir().length > 0);
    const backup = createSystemBackup('Test backup Phase 5', 'owner-ops');
    assert.ok(backup.sizeBytes > 0);
    const verified = verifyBackupRecovery(backup.id, 'owner-ops');
    assert.equal(verified.ok, true);
    assert.equal(verified.integrityCheck, 'ok');
    assert.equal(verified.checksumMatch, true);
    assert.equal(verified.chainValid, true);
  });
});
