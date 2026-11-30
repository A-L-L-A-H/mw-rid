import { Hono } from 'hono';
import type { Context } from 'hono';
import { OidcError } from '../oidc/types.js';
import { readFormOrJson, readJsonBodySafe, type RidAppServices } from './context.js';
import { renderShell } from './ui.js';

function handleOidcError(
  err: unknown,
  defaultStatus: 400 | 401 | 404 = 400,
): { body: Record<string, string>; status: 400 | 401 | 404 } | null {
  if (!(err instanceof OidcError)) {
    return null;
  }
  const status = err.error === 'invalid_credentials' ? 401 : (err.statusCode as 400 | 401 | 404) || defaultStatus;
  return { body: { error: err.error, error_description: err.errorDescription }, status };
}

function registerDiscoveryRoute(app: Hono, svc: RidAppServices): void {
  app.get('/.well-known/openid-configuration', (c) =>
    c.json(svc.oidcEngine.getDiscoveryDocument(), 200, { 'cache-control': 'no-store' }),
  );
}

function registerJwksRoute(app: Hono, svc: RidAppServices): void {
  app.get('/jwks', (c) => {
    const publicJwks = svc.keyManager.getPublicJwks();
    return c.body(JSON.stringify(publicJwks), 200, {
      'content-type': 'application/jwk-set+json; charset=utf-8',
      'access-control-allow-origin': '*',
      'cache-control': 'no-store',
    });
  });
}

function registerAuthStartRoute(app: Hono, svc: RidAppServices): void {
  app.get('/auth', async (c) => {
    try {
      const result = await svc.oidcEngine.startAuthorization(new URL(c.req.url).searchParams);
      c.header('set-cookie', `_mw_rid_uid=${result.uid}; Path=/; HttpOnly; SameSite=Lax`);
      return c.redirect(result.redirectTo, 303);
    } catch (err) {
      const mapped = handleOidcError(err);
      if (mapped) return c.json(mapped.body, mapped.status);
      throw err;
    }
  });
}

function registerAuthResumeRoute(app: Hono, svc: RidAppServices): void {
  app.get('/auth/:uid', async (c) => {
    try {
      const target = await svc.oidcEngine.resumeAuthorization(c.req.param('uid'));
      return c.redirect(target, 303);
    } catch (err) {
      const mapped = handleOidcError(err);
      if (mapped) return c.json(mapped.body, mapped.status);
      throw err;
    }
  });
}

async function handleInteractionGet(c: Context, svc: RidAppServices): Promise<Response> {
  const acceptsHtml = (c.req.header('accept') ?? '').includes('text/html');
  if (acceptsHtml) {
    return c.html(renderShell('Sign in'));
  }
  const uid = c.req.param('uid');
  if (!uid) return c.json({ error: 'invalid_request', error_description: 'Missing interaction uid.' }, 400);
  try {
    const details = await svc.oidcEngine.getInteraction(uid);
    return c.json({
      uid: details.uid,
      prompt: 'login',
      client_id: details.params.client_id,
      login_url: `/interaction/${details.uid}/login`,
    });
  } catch (err) {
    const mapped = handleOidcError(err, 404);
    if (mapped) return c.json(mapped.body, mapped.status);
    throw err;
  }
}

function registerInteractionRoutes(app: Hono, svc: RidAppServices): void {
  app.get('/interaction/:uid', (c) => handleInteractionGet(c, svc));

  app.post('/interaction/:uid/login', async (c) => {
    try {
      const body = await readJsonBodySafe(c.req.raw);
      const result = await svc.oidcEngine.submitInteractionLogin(
        c.req.param('uid'),
        String(body.username ?? '').trim(),
        String(body.password ?? ''),
      );
      const wantsJson = c.req.header('accept')?.includes('application/json');
      if (wantsJson) {
        return c.json({ redirectTo: result.redirectTo }, 200);
      }
      return c.redirect(result.redirectTo, 303);
    } catch (err) {
      const mapped = handleOidcError(err);
      if (mapped) {
        const wantsJson = c.req.header('accept')?.includes('application/json');
        if (wantsJson) {
          return c.json(mapped.body, mapped.status);
        }
      }
      throw err;
    }
  });
}

function registerDeviceAuthorizationRoute(app: Hono, svc: RidAppServices): void {
  app.post('/device_authorization', async (c) => {
    try {
      const form = await readFormOrJson(c.req.raw);
      return c.json(await svc.oidcEngine.startDeviceAuthorization(form), 200, { 'cache-control': 'no-store' });
    } catch (err) {
      const mapped = handleOidcError(err);
      if (mapped) return c.json(mapped.body, mapped.status);
      throw err;
    }
  });
}

function registerDeviceApprovalRoutes(app: Hono, svc: RidAppServices): void {
  app.get('/device', (c) => c.html(renderShell('Device sign in')));

  app.post('/device', async (c) => {
    try {
      const form = await readFormOrJson(c.req.raw);
      const userCode = (form.get('user_code') ?? '').trim().toUpperCase();
      const action = (form.get('action') ?? 'approve').trim();
      if (!userCode) {
        return c.json({ error: 'invalid_request', error_description: 'user_code is required.' }, 400);
      }
      const pending = await svc.oidcEngine.getPendingDeviceAuthorization(userCode);
      if (!pending) {
        return c.json({ error: 'expired_token', error_description: 'Device request is invalid or expired.' }, 404);
      }
      if (action === 'deny') {
        const denied = await svc.oidcEngine.denyDeviceAuthorization(userCode);
        return c.json({ status: denied ? 'denied' : 'unknown_request' }, 200);
      }
      const approved = await svc.oidcEngine.loginAndApproveDeviceAuthorization(
        userCode,
        (form.get('username') ?? '').trim(),
        String(form.get('password') ?? ''),
      );
      if (!approved) {
        return c.json({ error: 'invalid_request', error_description: 'Device request is invalid or expired.' }, 404);
      }
      return c.json({ status: 'approved', client_id: pending.clientId, scope: pending.scope }, 200);
    } catch (err) {
      const mapped = handleOidcError(err);
      if (mapped) return c.json(mapped.body, mapped.status);
      throw err;
    }
  });
}

function registerTokenRoute(app: Hono, svc: RidAppServices): void {
  app.post('/token', async (c) => {
    try {
      const form = await readFormOrJson(c.req.raw);
      const grantType = (form.get('grant_type') ?? '').trim();
      const authHeader = c.req.header('authorization');
      if (grantType === 'authorization_code') {
        return c.json(await svc.oidcEngine.exchangeAuthorizationCode(form), 200);
      }
      if (grantType === 'refresh_token') {
        return c.json(await svc.oidcEngine.exchangeRefreshToken(form), 200);
      }
      if (grantType === 'client_credentials') {
        return c.json(await svc.oidcEngine.exchangeClientCredentials(form, authHeader), 200);
      }
      if (grantType === 'urn:ietf:params:oauth:grant-type:device_code') {
        return c.json(await svc.oidcEngine.exchangeDeviceCode(form), 200);
      }
      throw new OidcError('unsupported_grant_type', `Unsupported grant_type: ${grantType || 'missing'}`);
    } catch (err) {
      const mapped = handleOidcError(err);
      if (mapped) return c.json(mapped.body, mapped.status);
      throw err;
    }
  });
}

function registerUserInfoAndRevocationRoutes(app: Hono, svc: RidAppServices): void {
  app.get('/me', async (c) => {
    try {
      return c.json(await svc.oidcEngine.getUserInfo(c.req.header('authorization')), 200);
    } catch (err) {
      const mapped = handleOidcError(err, 401);
      if (mapped) return c.json(mapped.body, 401);
      throw err;
    }
  });

  app.post('/token/revocation', async (c) => {
    const form = await readFormOrJson(c.req.raw);
    await svc.oidcEngine.revokeToken(form.get('token') ?? '');
    return c.json({ revoked: true }, 200);
  });
}

export function registerOidcRoutes(app: Hono, svc: RidAppServices): void {
  registerDiscoveryRoute(app, svc);
  registerJwksRoute(app, svc);
  registerAuthStartRoute(app, svc);
  registerAuthResumeRoute(app, svc);
  registerInteractionRoutes(app, svc);
  registerDeviceAuthorizationRoute(app, svc);
  registerDeviceApprovalRoutes(app, svc);
  registerTokenRoute(app, svc);
  registerUserInfoAndRevocationRoutes(app, svc);
}
