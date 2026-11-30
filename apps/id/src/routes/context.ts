import type { SigningKeyManager, KeyRotationResult, RotateSigningKeyOptions } from '../crypto/keys.js';
import type { OidcEngine } from '../oidc/engine.js';
import type { EmailOtpService } from '../services/email-otp.js';
import type { GoogleOAuthService } from '../services/google-oauth.js';
import type { JtiRevocationService } from '../services/jti-revocation.js';
import type { TenantApiKeyService } from '../services/tenant-api-keys.js';
import type { IdentityStore } from '../storage/types.js';

export interface RidAppServices {
  issuer: string;
  nodeEnv: string;
  adminSecret?: string;
  bootstrapSecret?: string;
  store: IdentityStore;
  keyManager: SigningKeyManager;
  oidcEngine: OidcEngine;
  emailOtpService: EmailOtpService;
  googleOAuthService: GoogleOAuthService;
  tenantApiKeyService: TenantApiKeyService;
  jtiRevocationService: JtiRevocationService;
  rotateSigningKeys: (options?: RotateSigningKeyOptions) => Promise<KeyRotationResult>;
  expireGraceSigningKey: () => Promise<boolean>;
}

export async function readJsonBodySafe(request: Request): Promise<Record<string, unknown>> {
  const text = (await request.text()).trim();
  if (!text) {
    return {};
  }
  const parsed = JSON.parse(text) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {};
  }
  return parsed as Record<string, unknown>;
}

export async function readFormOrJson(request: Request): Promise<URLSearchParams> {
  const contentType = (request.headers.get('content-type') ?? '').toLowerCase();
  const raw = await request.text();
  if (contentType.includes('application/json')) {
    const obj = raw.trim() ? (JSON.parse(raw) as Record<string, unknown>) : {};
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(obj)) {
      if (v !== undefined && v !== null) {
        params.set(k, String(v));
      }
    }
    return params;
  }
  return new URLSearchParams(raw);
}
