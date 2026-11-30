import type { ExecutionContext } from '@cloudflare/workers-types';
import { createRidApp } from './app.js';
import { readEnvValue, resolveIssuer, type RidWorkerEnv } from './config.js';
import { createRidServicesFromEnv } from './runtime.js';
import { createD1IdentityStore } from './storage/d1-store.js';

export default {
  async fetch(request: Request, env: RidWorkerEnv, _ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/health') {
      const nodeEnv = readEnvValue(env, 'NODE_ENV') ?? 'development';
      const issuer = resolveIssuer(env, nodeEnv, undefined, url.origin);
      return new Response(JSON.stringify({ status: 'ok', service: 'mw-rid', issuer }), {
        status: 200,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        },
      });
    }

    if (!env.DB) {
      return new Response(
        JSON.stringify({ error: 'misconfigured', message: 'Missing Cloudflare D1 binding DB.' }),
        {
          status: 500,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        },
      );
    }

    const store = createD1IdentityStore(env.DB);
    const services = await createRidServicesFromEnv({
      env,
      store,
      fallbackOrigin: url.origin,
    });
    const app = createRidApp(services);
    return app.fetch(request, env as unknown as Record<string, unknown>);
  },
};
