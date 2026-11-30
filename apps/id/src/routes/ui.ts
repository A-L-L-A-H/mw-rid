import { Hono } from 'hono';
import type { RidAppServices } from './context.js';

function renderShell(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${title} — MoonWitness Identity</title>
    <link rel="stylesheet" href="/assets/styles.css" />
  </head>
  <body>
    <div id="root">${body}</div>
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

  app.get('/setup', (c) => {
    return c.html(
      renderShell(
        'Setup',
        '<h1>Set up your identity provider</h1>' +
        '<form data-onboard>' +
        '<input name="setupSecret" type="password" placeholder="Setup secret" />' +
        '<input name="username" placeholder="Owner username" />' +
        '<input name="password" type="password" placeholder="Password (min 8 chars)" />' +
        '<button type="submit">Create owner</button>' +
        '</form>',
      ),
    );
  });

  app.get('/login', (c) => {
    return c.html(
      renderShell(
        'Sign in',
        '<h1>Sign in</h1>' +
        '<form data-login>' +
        '<input name="username" placeholder="Username" />' +
        '<input name="password" type="password" placeholder="Password" />' +
        '<button type="submit">Sign in</button>' +
        '</form>',
      ),
    );
  });
}