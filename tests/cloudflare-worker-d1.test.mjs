import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { getPlatformProxy } from 'wrangler';
import worker from '../apps/id/dist/worker.js';
import { buildAuthorizationUrl, createPkcePair, verifyAccessToken } from '../packages/rid-sdk/dist/index.js';

const ISSUER = 'https://id.moonwitness.workers.dev';
const AUDIENCE = 'urn:moonwitness:api';
const ADMIN_SECRET = 'test-cf-admin-secret-01';
const BOOTSTRAP_SECRET = 'test-cf-bootstrap-secret-01';

async function applyD1Schema(db) {
  const sql = await readFile(resolve(import.meta.dirname, '../migrations/0001_init.sql'), 'utf8');
  const statements = sql
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  for (const stmt of statements) {
    await db.prepare(stmt).run();
  }
}

function createWorkerCaller(baseEnv) {
  const ctx = {
    waitUntil: () => {},
    passThroughOnException: () => {},
    props: {},
  };
  return (path, init = {}) => {
    const url = path.startsWith('http') ? path : `${ISSUER}${path}`;
    const request = new Request(url, init);
    return worker.fetch(request, baseEnv, ctx);
  };
}

async function runPkceAuthorizeAndExchange(callWorker, username, password) {
  const pkce = createPkcePair();
  const redirectUri = 'http://127.0.0.1:3000/auth/callback';
  const authUrl = buildAuthorizationUrl({
    authorizationEndpoint: `${ISSUER}/auth`,
    clientId: 'mw-board',
    redirectUri,
    scope: 'openid profile email offline_access',
    state: 'cf-d1-state-01',
    codeChallenge: pkce.codeChallenge,
    resource: AUDIENCE,
  });

  const authResp = await callWorker(authUrl);
  assert.equal(authResp.status, 303);
  const interactionPath = authResp.headers.get('location');
  assert.ok(interactionPath?.startsWith('/interaction/'));

  const loginResp = await callWorker(`${interactionPath}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  assert.equal(loginResp.status, 303);
  const resumePath = loginResp.headers.get('location');
  assert.ok(resumePath?.startsWith('/auth/'));

  const callbackResp = await callWorker(resumePath);
  assert.equal(callbackResp.status, 303);
  const code = new URL(callbackResp.headers.get('location')).searchParams.get('code');
  assert.ok(code);

  const tokenResp = await callWorker('/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: 'mw-board',
      code,
      redirect_uri: redirectUri,
      code_verifier: pkce.codeVerifier,
      resource: AUDIENCE,
    }),
  });
  assert.equal(tokenResp.status, 200);
  return tokenResp.json();
}

test('Cloudflare Worker + D1 full parity flow', async (t) => {
  const localDirectory = await mkdtemp(join(tmpdir(), 'mw-rid-wrangler-'));
  const localConfigPath = join(localDirectory, 'wrangler.toml');
  const sourceConfig = await readFile(resolve(import.meta.dirname, '../wrangler.toml'), 'utf8');
  const localConfig = [
    sourceConfig.trimEnd(),
    '',
    '[[d1_databases]]',
    'binding = "DB"',
    'database_name = "mw-rid-test"',
    'database_id = "local-test-db"',
    '',
  ].join(String.fromCharCode(10));
  await writeFile(localConfigPath, localConfig, 'utf8');
  const proxy = await getPlatformProxy({
    configPath: localConfigPath,
    persist: false,
    d1Databases: { DB: 'local-test-db' },
  });

  try {
    await applyD1Schema(proxy.env.DB);
    const { privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });

    const workerEnv = {
      DB: proxy.env.DB,
      NODE_ENV: 'staging',
      MW_RID_ISSUER: ISSUER,
      MW_RID_DEFAULT_AUDIENCE: AUDIENCE,
      MW_RID_ADMIN_SECRET: ADMIN_SECRET,
      MW_RID_BOOTSTRAP_SECRET: BOOTSTRAP_SECRET,
      MW_RID_KEY_ENCRYPTION_KEY: 'cf-d1-seal-secret-32bytes-minimum!',
      MW_RID_OTP_SECRET: 'cf-d1-otp-secret-01',
      MW_RID_SIGNING_KEY_PEM: privateKey,
    };

    const callWorker = createWorkerCaller(workerEnv);

    // 1. Health & readiness against D1
    const healthResp = await callWorker('/health');
    assert.equal(healthResp.status, 200);
    const readyResp = await callWorker('/readyz');
    assert.equal(readyResp.status, 200);
    assert.equal((await readyResp.json()).status, 'ready');

    // 2. Admin guard rejects unauthenticated operator calls
    const unauthCreate = await callWorker('/api/accounts', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'unauth', password: 'Password!123' }),
    });
    assert.equal(unauthCreate.status, 401);

    const unauthRotate = await callWorker('/api/keys/rotate', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(unauthRotate.status, 401);

    // 3. One-time bootstrap on D1
    const bootstrap1 = await callWorker('/api/bootstrap', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        setupSecret: BOOTSTRAP_SECRET,
        username: 'cf_founder',
        password: 'StrongPassword!123',
        email: 'cf-founder@moonwitness.local',
      }),
    });
    assert.equal(bootstrap1.status, 201);
    const owner = await bootstrap1.json();

    const bootstrap2 = await callWorker('/api/bootstrap', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        setupSecret: BOOTSTRAP_SECRET,
        username: 'cf_founder_2',
        password: 'StrongPassword!456',
      }),
    });
    assert.equal(bootstrap2.status, 409);

    // 4. OIDC PKCE + Refresh rotation + replay family revocation
    const tokens1 = await runPkceAuthorizeAndExchange(callWorker, 'cf_founder', 'StrongPassword!123');
    assert.ok(tokens1.access_token && tokens1.refresh_token);

    const refreshResp = await callWorker('/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: 'mw-board',
        refresh_token: tokens1.refresh_token,
      }),
    });
    assert.equal(refreshResp.status, 200);
    const tokens2 = await refreshResp.json();
    assert.notEqual(tokens2.refresh_token, tokens1.refresh_token);

    // Replay of tokens1.refresh_token MUST fail AND revoke the whole grant family (invalidating tokens2.refresh_token)
    const replayResp = await callWorker('/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: 'mw-board',
        refresh_token: tokens1.refresh_token,
      }),
    });
    assert.equal(replayResp.status, 400);

    const revokedFamilyResp = await callWorker('/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: 'mw-board',
        refresh_token: tokens2.refresh_token,
      }),
    });
    assert.equal(revokedFamilyResp.status, 400);

    // 5. Key rotation persists in D1 across Worker fetch() calls
    const keysBefore = await (
      await callWorker('/api/keys', {
        headers: { authorization: `Bearer ${ADMIN_SECRET}` },
      })
    ).json();

    const rotateResp = await callWorker('/api/keys/rotate', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${ADMIN_SECRET}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ graceWindowSeconds: 300 }),
    });
    assert.equal(rotateResp.status, 200);
    const rotated = await rotateResp.json();
    assert.notEqual(rotated.activeKid, keysBefore.activeKid);
    assert.equal(rotated.previousKid, keysBefore.activeKid);

    const jwksAfter = await (await callWorker('/jwks')).json();
    assert.equal(jwksAfter.keys.length, 2);
    assert.deepEqual(
      jwksAfter.keys.map((k) => k.kid),
      [rotated.activeKid, keysBefore.activeKid],
    );

    // Verify token signed before rotation using dual-kid JWKS fetched from Worker
    const verified = await verifyAccessToken({
      token: tokens1.access_token,
      issuer: ISSUER,
      audience: AUDIENCE,
      jwksUri: `${ISSUER}/jwks`,
      fetchImpl: async (u) => callWorker(String(u)),
    });
    assert.equal(verified.payload.sub, owner.sub);

    // 6. OTP replay prevention persisted in D1 across Worker calls
    const otpReq = await callWorker('/api/auth/otp/request', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'cf-founder@moonwitness.local', purpose: 'login_otp' }),
    });
    assert.equal(otpReq.status, 200);
    const otpBody = await otpReq.json();

    const otpVerify1 = await callWorker('/api/auth/otp/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'cf-founder@moonwitness.local',
        code: otpBody.previewCode,
        token: otpBody.token,
        purpose: 'login_otp',
      }),
    });
    assert.equal(otpVerify1.status, 200);

    const otpVerifyReplay = await callWorker('/api/auth/otp/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'cf-founder@moonwitness.local',
        code: otpBody.previewCode,
        token: otpBody.token,
        purpose: 'login_otp',
      }),
    });
    assert.equal(otpVerifyReplay.status, 401);
    assert.equal((await otpVerifyReplay.json()).reason, 'already_used');
  } finally {
    await proxy.dispose();
    await rm(localDirectory, { recursive: true, force: true });
  }
});
