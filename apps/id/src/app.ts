import { Hono } from 'hono';
import { makeAdminGuard, registerAdminRoutes } from './routes/admin.js';
import { registerAuthRoutes } from './routes/auth.js';
import type { RidAppServices } from './routes/context.js';
import { registerOidcRoutes } from './routes/oidc.js';
import { registerSecurityRoutes } from './routes/security.js';
import { registerUiRoutes } from './routes/ui.js';

export function createRidApp(svc: RidAppServices): Hono {
  const app = new Hono();

  app.use('*', async (c, next) => {
    await next();
    c.header('x-content-type-options', 'nosniff');
    if (!c.res.headers.has('cache-control')) {
      c.header('cache-control', 'no-store');
    }
    if (new URL(c.req.url).protocol === 'https:') {
      c.header('strict-transport-security', 'max-age=31536000; includeSubDomains');
    }
  });

  app.get('/health', (c) => {
    return c.json({ status: 'ok', service: 'mw-rid', issuer: svc.issuer }, 200);
  });

  app.get('/readyz', async (c) => {
    try {
      const ok = await svc.store.ping();
      if (!ok) {
        return c.json({ status: 'error', service: 'mw-rid' }, 503);
      }
      return c.json({ status: 'ready', service: 'mw-rid', issuer: svc.issuer }, 200);
    } catch {
      return c.json({ status: 'error', service: 'mw-rid' }, 503);
    }
  });

  registerOidcRoutes(app, svc);
  registerAuthRoutes(app, svc);
  registerAdminRoutes(app, svc);
  registerSecurityRoutes(app, svc, makeAdminGuard(svc));
  registerUiRoutes(app, svc);

  app.onError((error, c) => {
    const message = error instanceof Error ? error.message : 'Internal server error';
    return c.json({ error: 'internal_error', message }, 500);
  });

  return app;
}
