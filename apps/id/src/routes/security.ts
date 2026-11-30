import { Hono } from 'hono';
import type { AdminMiddleware } from './admin.js';
import { readJsonBodySafe, type RidAppServices } from './context.js';

function registerCreateAndListTenantKeys(app: Hono, svc: RidAppServices, adminGuard: AdminMiddleware): void {
  app.post('/api/tenants/:tenantId/api-keys', adminGuard, async (c) => {
    const tenantId = decodeURIComponent(c.req.param('tenantId') ?? '').trim();
    const body = await readJsonBodySafe(c.req.raw);
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    const scopes = Array.isArray(body.scopes) ? body.scopes.map((e) => String(e)) : undefined;
    const expiresInDays = typeof body.expiresInDays === 'number' ? body.expiresInDays : undefined;
    if (!tenantId || !name) {
      return c.json({ error: 'invalid_request', message: 'tenantId and name are required.' }, 400);
    }
    try {
      const created = await svc.tenantApiKeyService.createKey({ tenantId, name, scopes, expiresInDays });
      return c.json({ key: created.key, apiKey: created.apiKey }, 201);
    } catch (err) {
      return c.json({ error: 'invalid_request', message: err instanceof Error ? err.message : 'failed' }, 400);
    }
  });

  app.get('/api/tenants/:tenantId/api-keys', adminGuard, async (c) => {
    const tenantId = decodeURIComponent(c.req.param('tenantId') ?? '').trim();
    if (!tenantId) {
      return c.json({ error: 'invalid_request', message: 'tenantId is required.' }, 400);
    }
    return c.json({ tenantId, keys: await svc.tenantApiKeyService.listKeys(tenantId) }, 200);
  });
}

function registerVerifyAndRevokeTenantKeys(app: Hono, svc: RidAppServices, adminGuard: AdminMiddleware): void {
  app.post('/api/api-keys/verify', async (c) => {
    const body = await readJsonBodySafe(c.req.raw);
    const authHeader = c.req.header('authorization') ?? '';
    const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
    const rawKey = String(body.apiKey ?? body.api_key ?? bearer).trim();
    if (!rawKey) {
      return c.json({ error: 'invalid_request', message: 'apiKey is required.' }, 400);
    }
    const verified = await svc.tenantApiKeyService.verifyKey(rawKey);
    if (!verified.valid) {
      return c.json({ valid: false, error: 'invalid_api_key', reason: verified.reason }, 401);
    }
    return c.json(verified, 200);
  });

  app.post('/api/api-keys/:id/revoke', adminGuard, async (c) => {
    const keyId = decodeURIComponent(c.req.param('id') ?? '').trim();
    const body = await readJsonBodySafe(c.req.raw);
    const tenantId =
      typeof body.tenantId === 'string' && body.tenantId.trim().length > 0
        ? body.tenantId.trim()
        : (c.req.query('tenantId') ?? undefined);
    const revoked = await svc.tenantApiKeyService.revokeKey(keyId, tenantId);
    if (!revoked) {
      return c.json({ error: 'not_found', message: 'API key not found or already revoked.' }, 404);
    }
    return c.json({ id: keyId, revoked: true }, 200);
  });
}

function registerRevocationCheckAndWrite(app: Hono, svc: RidAppServices, adminGuard: AdminMiddleware): void {
  app.all('/api/revocations/check', async (c) => {
    if (c.req.method !== 'GET' && c.req.method !== 'POST') {
      return c.json({ error: 'method_not_allowed' }, 405);
    }
    const body = c.req.method === 'POST' ? await readJsonBodySafe(c.req.raw) : {};
    const jti = String(body.jti ?? c.req.query('jti') ?? '').trim();
    const token = String(body.token ?? c.req.query('token') ?? '').trim();
    if (!jti && !token) {
      return c.json({ error: 'invalid_request', message: 'jti or token is required.' }, 400);
    }
    try {
      return c.json(await svc.jtiRevocationService.check({ jti, token }), 200);
    } catch (err) {
      return c.json({ error: 'invalid_request', message: err instanceof Error ? err.message : 'failed' }, 400);
    }
  });

  app.post('/api/revocations', adminGuard, async (c) => {
    const body = await readJsonBodySafe(c.req.raw);
    try {
      const result = await svc.jtiRevocationService.revoke({
        jti: typeof body.jti === 'string' ? body.jti.trim() : undefined,
        token: typeof body.token === 'string' ? body.token.trim() : undefined,
        kid: typeof body.kid === 'string' ? body.kid.trim() : undefined,
        sub: typeof body.sub === 'string' ? body.sub.trim() : undefined,
        reason: typeof body.reason === 'string' ? body.reason.trim() : undefined,
        expiresAt: typeof body.expiresAt === 'number' ? body.expiresAt : undefined,
      });
      return c.json({ revoked: true, created: result.created, revocation: result.revocation }, result.created ? 201 : 200);
    } catch (err) {
      return c.json({ error: 'invalid_request', message: err instanceof Error ? err.message : 'failed' }, 400);
    }
  });
}

function registerRevocationSyncRoute(app: Hono, svc: RidAppServices): void {
  app.get('/api/revocations', async (c) => {
    const sinceParam = c.req.query('since')?.trim();
    const since = sinceParam ? Number(sinceParam) : undefined;
    if (since !== undefined && (!Number.isFinite(since) || since < 0)) {
      return c.json({ error: 'invalid_request', message: 'since must be a non-negative number.' }, 400);
    }
    const limitParam = c.req.query('limit')?.trim();
    const limit = limitParam ? Number(limitParam) : undefined;
    if (limit !== undefined && (!Number.isFinite(limit) || limit <= 0)) {
      return c.json({ error: 'invalid_request', message: 'limit must be a positive number.' }, 400);
    }
    const sinceRevokedAt = c.req.query('sinceRevokedAt') ?? undefined;
    const includeExpired = c.req.query('includeExpired') === 'true' || c.req.query('includeExpired') === '1';
    return c.json(await svc.jtiRevocationService.sync({ since, sinceRevokedAt, limit, includeExpired }), 200);
  });
}

export function registerSecurityRoutes(app: Hono, svc: RidAppServices, adminGuard: AdminMiddleware): void {
  registerCreateAndListTenantKeys(app, svc, adminGuard);
  registerVerifyAndRevokeTenantKeys(app, svc, adminGuard);
  registerRevocationCheckAndWrite(app, svc, adminGuard);
  registerRevocationSyncRoute(app, svc);
}
