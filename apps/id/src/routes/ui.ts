import { Hono } from 'hono';
import type { RidAppServices } from './context.js';

export function renderShell(title: string): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${title} — MoonWitness Identity</title>
    <link rel="stylesheet" href="/assets/styles.css" />
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/assets/main.js"></script>
  </body>
</html>`;
}

export function registerUiRoutes(app: Hono, svc: RidAppServices): void {
  app.get('/api/setup/status', async (c) => {
    const status = await svc.store.getBootstrapStatus();
    const ownerConfigured = Boolean(status.ownerSub);
    if (ownerConfigured) {
      return c.json(
        {
          status: 'complete',
          setupRequired: false,
          message: 'Platform Owner already configured.',
        },
        409,
      );
    }
    return c.json(
      {
        status: 'pending',
        setupRequired: true,
        message: 'Platform Owner bootstrap required.',
      },
      200,
    );
  });

  app.get('/', async (c) => {
    const status = await svc.store.getBootstrapStatus();
    const ownerConfigured = Boolean(status.ownerSub);
    return c.redirect(ownerConfigured ? '/login' : '/setup', 303);
  });

  app.get('/setup', (c) => c.html(renderShell('Setup')));
  app.get('/login', (c) => c.html(renderShell('Sign in')));
  app.get('/how-to', (c) => c.html(renderShell('How to integrate')));
}
