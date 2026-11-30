import { Hono } from 'hono';
import { hashSecretSha256 } from '../crypto/passwords.js';
import { isValidEmailOtpPurpose } from '../services/email-otp.js';
import { GoogleOAuthError } from '../services/google-oauth.js';
import { readJsonBodySafe, type RidAppServices } from './context.js';

function registerBootstrapRoute(app: Hono, svc: RidAppServices): void {
  app.post('/api/bootstrap', async (c) => {
    const body = await readJsonBodySafe(c.req.raw);
    const setupSecret = String(body.setupSecret ?? '');
    const username = String(body.username ?? '').trim();
    const password = String(body.password ?? '');
    const email = typeof body.email === 'string' ? body.email.trim() : undefined;

    if (!setupSecret || !username || password.length < 8) {
      return c.json(
        { error: 'invalid_request', message: 'setupSecret, username, and password (min 8 chars) are required.' },
        400,
      );
    }
    if (svc.bootstrapSecret) {
      await svc.store.initBootstrapSecretHash(hashSecretSha256(svc.bootstrapSecret));
    }

    try {
      const owner = await svc.store.bootstrapPlatformOwner({ setupSecret, username, password, email });
      return c.json({ sub: owner.sub, username: owner.username, role: owner.role, status: owner.status }, 201);
    } catch (err) {
      const code = err instanceof Error ? err.message : 'BOOTSTRAP_FAILED';
      if (code === 'BOOTSTRAP_ALREADY_CONSUMED') {
        return c.json({ error: 'bootstrap_consumed', message: 'Platform Owner bootstrap already completed.' }, 409);
      }
      if (code === 'BOOTSTRAP_INVALID_SECRET') {
        return c.json({ error: 'invalid_bootstrap_secret', message: 'Invalid bootstrap setup secret.' }, 403);
      }
      return c.json({ error: 'bootstrap_failed', message: code }, 400);
    }
  });
}

function registerOtpRequestRoute(app: Hono, svc: RidAppServices): void {
  app.post('/api/auth/otp/request', async (c) => {
    const body = await readJsonBodySafe(c.req.raw);
    const email = typeof body.email === 'string' ? body.email.trim() : '';
    const purposeRaw = body.purpose ?? 'login_otp';
    if (!email || !isValidEmailOtpPurpose(purposeRaw)) {
      return c.json({ error: 'invalid_request', message: 'Valid email and purpose are required.' }, 400);
    }
    try {
      const result = await svc.emailOtpService.sendOtp({ email, purpose: purposeRaw });
      const payload: Record<string, unknown> = {
        sent: true,
        delivery: result.delivery,
        token: result.token,
        expiresAt: result.expiresAt,
      };
      if (result.messageId !== undefined) payload.messageId = result.messageId;
      if (svc.nodeEnv !== 'production' && result.previewCode !== undefined) payload.previewCode = result.previewCode;
      return c.json(payload, 200);
    } catch (err) {
      return c.json({ error: 'otp_request_failed', message: err instanceof Error ? err.message : 'failed' }, 400);
    }
  });
}

function registerOtpVerifyAndResetRoutes(app: Hono, svc: RidAppServices): void {
  app.post('/api/auth/otp/verify', async (c) => {
    const body = await readJsonBodySafe(c.req.raw);
    const email = typeof body.email === 'string' ? body.email.trim() : '';
    const code = typeof body.code === 'string' ? body.code.trim() : '';
    const token = typeof body.token === 'string' ? body.token.trim() : '';
    const purpose = body.purpose ?? 'login_otp';
    if (!email || !code || !token || !isValidEmailOtpPurpose(purpose)) {
      return c.json({ error: 'invalid_request', message: 'email, code, token, and purpose are required.' }, 400);
    }
    const v = await svc.emailOtpService.verifyOtp({ email, code, token, purpose });
    if (!v.valid) return c.json({ error: 'invalid_otp', reason: v.reason }, 401);
    return c.json({ verified: true, email: v.email, purpose: v.purpose }, 200);
  });

  app.post('/api/auth/password-reset/confirm', async (c) => {
    const body = await readJsonBodySafe(c.req.raw);
    const email = typeof body.email === 'string' ? body.email.trim() : '';
    const code = typeof body.code === 'string' ? body.code.trim() : '';
    const token = typeof body.token === 'string' ? body.token.trim() : '';
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
    if (!email || !code || !token || newPassword.length < 8) {
      return c.json({ error: 'invalid_request', message: 'Valid email, code, token, and newPassword required.' }, 400);
    }
    const v = await svc.emailOtpService.verifyOtp({ email, code, token, purpose: 'password_reset' });
    if (!v.valid) return c.json({ error: 'invalid_otp', reason: v.reason }, 401);
    const account = await svc.store.findAccountByEmail(v.email);
    if (!account || account.status !== 'active') {
      return c.json({ error: 'account_not_found', message: 'Active account for email not found.' }, 404);
    }
    await svc.store.updateAccountPassword(account.sub, newPassword);
    return c.json({ reset: true, sub: account.sub, email: v.email }, 200);
  });
}

function registerGoogleStartRoute(app: Hono, svc: RidAppServices): void {
  app.get('/api/auth/google/start', (c) => {
    if (!svc.googleOAuthService.isConfigured()) {
      return c.json({ error: 'google_oauth_not_configured', message: 'Google OAuth is not configured.' }, 503);
    }
    const authResult = svc.googleOAuthService.buildAuthorizationUrl({
      loginHint: c.req.query('login_hint') ?? undefined,
    });
    return c.json({ url: authResult.url, state: authResult.state, expiresAt: authResult.expiresAt }, 200);
  });
}

function registerGoogleCallbackRoute(app: Hono, svc: RidAppServices): void {
  app.get('/api/auth/google/callback', async (c) => {
    if (!svc.googleOAuthService.isConfigured()) {
      return c.json({ error: 'google_oauth_not_configured', message: 'Google OAuth is not configured.' }, 503);
    }
    const oauthError = c.req.query('error');
    if (oauthError) return c.json({ error: 'google_oauth_error', message: oauthError }, 400);
    const code = (c.req.query('code') ?? '').trim();
    const state = (c.req.query('state') ?? '').trim();
    if (!code || !state) {
      return c.json({ error: 'invalid_request', message: 'code and state query parameters are required.' }, 400);
    }
    try {
      const result = await svc.googleOAuthService.authenticateCallback({ code, state, identityDb: svc.store });
      return c.json(
        {
          authenticated: true,
          created: result.created,
          linked: result.linked,
          account: {
            sub: result.account.sub,
            username: result.account.username,
            email: result.account.email,
            role: result.account.role,
            status: result.account.status,
          },
          profile: {
            sub: result.profile.sub,
            email: result.profile.email,
            name: result.profile.name,
            hd: result.profile.hd,
          },
        },
        200,
      );
    } catch (err) {
      if (err instanceof GoogleOAuthError) {
        return c.json({ error: err.code, message: err.message }, err.statusCode as 400);
      }
      return c.json({ error: 'google_callback_failed', message: err instanceof Error ? err.message : 'failed' }, 500);
    }
  });
}

export function registerAuthRoutes(app: Hono, svc: RidAppServices): void {
  registerBootstrapRoute(app, svc);
  registerOtpRequestRoute(app, svc);
  registerOtpVerifyAndResetRoutes(app, svc);
  registerGoogleStartRoute(app, svc);
  registerGoogleCallbackRoute(app, svc);
}
