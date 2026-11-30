# mw-rid — Sovereign OIDC/OAuth2 identity provider and TypeScript SDK.

**Repository:** [`A-L-L-A-H/mw-rid`](https://github.com/A-L-L-A-H/mw-rid) · **Stack:** TypeScript · Hono · Cloudflare Workers · D1 (Node 24 dev compatible)

## What it does

Implements mandatory PKCE S256, RS256 signing with dual-`kid` JWKS rotation, rotating refresh tokens with replay detection, service principals (`client_credentials`), Google OAuth, Email OTP, tenant API keys, JTI revocation sync, and bootstrap admin flows.

## Quick start

Local Cloudflare Worker + D1:

```bash
npm ci
npm run cf:migrate:local
npm run cf:dev
```

Local Node 24 server (port 4480):

```bash
npm run build
npm run start
```

Deploy standalone to Cloudflare Workers after provisioning the target environment's D1 ID and secrets:

```bash
$env:MW_RID_D1_DATABASE_ID = "<real-d1-uuid>"
npm run cf:deploy:staging
npm run cf:deploy:production
```

`MW_RID_D1_DATABASE_ID` is read only at deploy time and is never committed. The GitHub deploy workflow is manual and uses protected `staging`/`production` environments.

## Verify

```bash
npm test
npm run test:sdk
npm run cf:dry-run
```

## UI & client build

The client is a Vite + React app (Cloudflare Vite plugin) built from `apps/id/client` and emitted to `dist/client`, served by the `ASSETS` binding. The worker build is emitted to `dist/mw_rid`. `npm run build` builds the SDK, worker, and client.

Onboarding routes (served by the worker):
- `GET /setup` — Platform Owner bootstrap form (HTML)
- `GET /login` — sign-in form (HTML)
- `GET /api/setup/status` — returns `200 { setupRequired: true }` while pending and `409 { status: "complete" }` once the Platform Owner has been bootstrapped.

## Configuration

- **Port:** 4480 (local Node mode) / Cloudflare Worker HTTP fetch (`apps/id/src/worker.ts`)
- **D1 Binding:** `DB` (`mw-rid-db`, migrations in `migrations/0001_init.sql`); local development materializes a local-only binding through `scripts/dev/run-worker-local.mjs`
- **Key configuration:** `MW_RID_ISSUER` · `MW_RID_DEFAULT_AUDIENCE` · `MW_RID_SIGNING_KEY_PEM` · `MW_RID_ADMIN_SECRET` · `MW_RID_BOOTSTRAP_SECRET` · `MW_RID_KEY_ENCRYPTION_KEY`

## Notes

Production fails closed without an explicit `MW_RID_ISSUER`, an RS256 signing key (`MW_RID_SIGNING_KEY_PEM`), or `MW_RID_ADMIN_SECRET`. Bootstrap uses `MW_RID_BOOTSTRAP_SECRET` once. The committed Wrangler config intentionally contains no remote D1 IDs; set `MW_RID_D1_DATABASE_ID` in the protected deployment environment before running a deploy command.
