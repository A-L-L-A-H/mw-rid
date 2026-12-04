import test from 'node:test';
import assert from 'node:assert/strict';
import { access } from 'node:fs/promises';
import { resolve } from 'node:path';
import { startRidServer } from '../apps/id/dist/server.js';
import { buildAuthorizationUrl, createPkcePair } from '../packages/rid-sdk/dist/index.js';

test('client build emits the stable asset paths used by the UI shell', async () => {
  await access(resolve('dist/client/assets/main.js'));
  await access(resolve('dist/client/assets/styles.css'));
});

test('GET /api/setup/status transitions pending -> 409 after bootstrap consumed', async () => {
  const running = await startRidServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    nodeEnv: 'test',
    bootstrapSecret: 't04-bootstrap-secret-01',
    signingKeyOptions: { nodeEnv: 'test', allowEphemeralKeys: true },
  });

  try {
    const pending = await fetch(`${running.url}/api/setup/status`);
    assert.equal(pending.status, 200);
    const pendingBody = await pending.json();
    assert.equal(pendingBody.setupRequired, true);
    assert.equal(pendingBody.status, 'pending');

    const bootstrap = await fetch(`${running.url}/api/bootstrap`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        setupSecret: 't04-bootstrap-secret-01',
        username: 't04_founder',
        password: 'StrongPassword!123',
        email: 't04-founder@moonwitness.local',
      }),
    });
    assert.equal(bootstrap.status, 201);

    const complete = await fetch(`${running.url}/api/setup/status`);
    assert.equal(complete.status, 409);
    const completeBody = await complete.json();
    assert.equal(completeBody.status, 'complete');
    assert.equal(completeBody.setupRequired, false);
  } finally {
    await running.close();
  }
});

test('GET /interaction/:uid serves the login shell to browsers and JSON to API clients', async () => {
  const running = await startRidServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    nodeEnv: 'test',
    bootstrapSecret: 't04-bootstrap-secret-03',
    signingKeyOptions: { nodeEnv: 'test', allowEphemeralKeys: true },
  });

  try {
    const pkce = createPkcePair();
    const authUrl = buildAuthorizationUrl({
      authorizationEndpoint: `${running.url}/auth`,
      clientId: 'mw-board',
      redirectUri: 'http://127.0.0.1:3000/auth/callback',
      scope: 'openid profile email',
      state: 't04-state-03',
      codeChallenge: pkce.codeChallenge,
      resource: 'urn:moonwitness:api',
    });
    const auth = await fetch(authUrl, { redirect: 'manual' });
    assert.equal(auth.status, 303);
    const interactionPath = auth.headers.get('location');
    assert.ok(interactionPath?.startsWith('/interaction/'));

    const browserView = await fetch(`${running.url}${interactionPath}`, {
      headers: { accept: 'text/html,application/xhtml+xml' },
    });
    assert.equal(browserView.status, 200);
    assert.match(browserView.headers.get('content-type') ?? '', /text\/html/);
    assert.match(await browserView.text(), /<div id="root"><\/div>/);

    const apiView = await fetch(`${running.url}${interactionPath}`, {
      headers: { accept: 'application/json' },
    });
    assert.equal(apiView.status, 200);
    const apiBody = await apiView.json();
    assert.equal(apiBody.uid, interactionPath.split('/').pop());
    assert.equal(apiBody.prompt, 'login');
  } finally {
    await running.close();
  }
});

test('GET /login and GET /setup return HTML, and /auth interaction redirects to login', async () => {
  const running = await startRidServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    nodeEnv: 'test',
    bootstrapSecret: 't04-bootstrap-secret-02',
    signingKeyOptions: { nodeEnv: 'test', allowEphemeralKeys: true },
  });

  try {
    const setup = await fetch(`${running.url}/setup`);
    assert.equal(setup.status, 200);
    assert.match(setup.headers.get('content-type') ?? '', /text\/html/);
    const setupHtml = await setup.text();
    assert.match(setupHtml, /<div id="root"><\/div>/);
    assert.match(setupHtml, /<script type="module" src="\/assets\/main\.js"><\/script>/);
    assert.match(setupHtml, /<link rel="stylesheet" href="\/assets\/styles\.css" \/>/);

    const login = await fetch(`${running.url}/login`);
    assert.equal(login.status, 200);
    assert.match(login.headers.get('content-type') ?? '', /text\/html/);
    const loginHtml = await login.text();
    assert.match(loginHtml, /<div id="root"><\/div>/);
    assert.match(loginHtml, /<script type="module" src="\/assets\/main\.js"><\/script>/);
    assert.match(loginHtml, /<link rel="stylesheet" href="\/assets\/styles\.css" \/>/);

    const bootstrap = await fetch(`${running.url}/api/bootstrap`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        setupSecret: 't04-bootstrap-secret-02',
        username: 't04_founder',
        password: 'StrongPassword!123',
        email: 't04-founder@moonwitness.local',
      }),
    });
    assert.equal(bootstrap.status, 201);

    const pkce = createPkcePair();
    const authUrl = buildAuthorizationUrl({
      authorizationEndpoint: `${running.url}/auth`,
      clientId: 'mw-board',
      redirectUri: 'http://127.0.0.1:3000/auth/callback',
      scope: 'openid profile email',
      state: 't04-state-01',
      codeChallenge: pkce.codeChallenge,
      resource: 'urn:moonwitness:api',
    });
    const auth = await fetch(authUrl, { redirect: 'manual' });
    assert.equal(auth.status, 303);
    const interactionPath = auth.headers.get('location');
    assert.ok(interactionPath?.startsWith('/interaction/'));
    const loginRedirect = await fetch(`${running.url}${interactionPath}/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 't04_founder', password: 'StrongPassword!123' }),
    });
    assert.equal(loginRedirect.status, 303);
    assert.ok(loginRedirect.headers.get('location')?.startsWith('/auth/'));
  } finally {
    await running.close();
  }
});