import { randomBytes, timingSafeEqual } from 'node:crypto';
import type { Context, Next } from 'hono';
import { Hono } from 'hono';
import { readJsonBodySafe, type RidAppServices } from './context.js';

export type AdminMiddleware = (c: Context, next: Next) => Promise<Response | void>;

function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function makeAdminGuard(svc: RidAppServices): AdminMiddleware {
  return async (c: Context, next: Next): Promise<Response | void> => {
    const secret = svc.adminSecret?.trim();
    if (!secret) {
      if (svc.nodeEnv === 'production') {
        return c.json({ error: 'unauthorized', message: 'MW_RID_ADMIN_SECRET is required in production.' }, 401);
      }
      await next();
      return;
    }

    const authHeader = c.req.header('authorization') ?? '';
    const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
    const headerSecret = (c.req.header('x-mw-admin-secret') ?? '').trim();
    const provided = bearer || headerSecret;

    if (!provided || !constantTimeEquals(provided, secret)) {
      return c.json({ error: 'unauthorized', message: 'Valid admin credential is required.' }, 401);
    }
    await next();
  };
}

function registerAccountAndPrincipalRoutes(app: Hono, svc: RidAppServices, adminGuard: AdminMiddleware): void {
  app.post('/api/accounts', adminGuard, async (c) => {
    const body = await readJsonBodySafe(c.req.raw);
    const username = String(body.username ?? '').trim();
    const password = String(body.password ?? '');
    const email = typeof body.email === 'string' ? body.email.trim() : undefined;

    if (!username || password.length < 8) {
      return c.json(
        { error: 'invalid_request', message: 'username and password (min 8 chars) are required.' },
        400,
      );
    }

    try {
      const account = await svc.store.createAccount({ username, password, email });
      return c.json(
        { sub: account.sub, username: account.username, role: account.role, status: account.status },
        201,
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : 'account_creation_failed';
      return c.json({ error: 'account_conflict', message }, 409);
    }
  });

  app.post('/api/service-principals', adminGuard, async (c) => {
    const body = await readJsonBodySafe(c.req.raw);
    const name = String(body.name ?? '').trim();
    const rawScopes = Array.isArray(body.scopes)
      ? body.scopes.map((scopeEntry) => String(scopeEntry))
      : ['api:read'];

    if (!name) {
      return c.json({ error: 'invalid_request', message: 'name is required.' }, 400);
    }

    const clientId = `sp_${randomBytes(12).toString('hex')}`;
    const clientSecret = `spsec_${randomBytes(24).toString('base64url')}`;
    const principal = await svc.store.registerServicePrincipal({
      name,
      clientId,
      clientSecret,
      scopes: rawScopes,
    });

    return c.json(
      {
        client_id: principal.client_id,
        client_secret: clientSecret,
        name: principal.name,
        scopes: rawScopes,
        status: principal.status,
      },
      201,
    );
  });
}

function registerOutboxAndKeyRoutes(app: Hono, svc: RidAppServices, adminGuard: AdminMiddleware): void {
  app.get('/api/outbox', adminGuard, async (c) => {
    const includeAcked = c.req.query('all') === 'true';
    const events = await svc.store.listOutboxEvents(!includeAcked);
    return c.json({ events }, 200);
  });

  app.post('/api/outbox/:id/ack', adminGuard, async (c) => {
    const eventId = Number(c.req.param('id'));
    const acked = await svc.store.ackOutboxEvent(eventId);
    if (!acked) {
      return c.json({ error: 'not_found', message: 'Outbox event not found or already acked.' }, 404);
    }
    return c.json({ id: eventId, acked: true }, 200);
  });

  app.get('/api/keys', adminGuard, (c) => {
    return c.json(svc.keyManager.getKeyStatus(), 200);
  });

  app.post('/api/keys/rotate', adminGuard, async (c) => {
    const body = await readJsonBodySafe(c.req.raw);
    const graceWindowSeconds =
      typeof body.graceWindowSeconds === 'number' ? body.graceWindowSeconds : undefined;
    const signingKeyPem =
      typeof body.signingKeyPem === 'string' && body.signingKeyPem.trim().length > 0
        ? body.signingKeyPem
        : undefined;

    try {
      const rotated = await svc.rotateSigningKeys({ graceWindowSeconds, signingKeyPem });
      return c.json({ rotated: true, ...rotated }, 200);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'key_rotation_failed';
      return c.json({ error: 'invalid_request', message }, 400);
    }
  });

  app.post('/api/keys/expire-grace', adminGuard, async (c) => {
    const expired = await svc.expireGraceSigningKey();
    return c.json({ expired, ...svc.keyManager.getKeyStatus() }, 200);
  });
}

export function registerAdminRoutes(app: Hono, svc: RidAppServices): void {
  const adminGuard = makeAdminGuard(svc);
  registerAccountAndPrincipalRoutes(app, svc, adminGuard);
  registerOutboxAndKeyRoutes(app, svc, adminGuard);
}
