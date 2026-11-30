import type { D1Database } from '@cloudflare/workers-types';

export interface RidWorkerEnv {
  DB?: D1Database;
  NODE_ENV?: string;
  MW_RID_ISSUER?: string;
  MW_RID_DEFAULT_AUDIENCE?: string;
  MW_RID_BOOTSTRAP_SECRET?: string;
  MW_RID_COOKIE_SECRET?: string;
  MW_RID_ADMIN_SECRET?: string;
  MW_RID_SIGNING_KEY_PEM?: string;
  MW_RID_PREVIOUS_SIGNING_KEY_PEM?: string;
  MW_RID_KEY_ENCRYPTION_KEY?: string;
  MW_RID_KEY_ROTATION_GRACE_SECONDS?: string;
  MW_RID_ALLOW_EPHEMERAL_KEYS?: string;
  MW_RID_OTP_SECRET?: string;
  MW_RID_OTP_FROM?: string;
  MW_RID_RESEND_API_KEY?: string;
  RESEND_API_KEY?: string;
  MW_RID_RESEND_API_URL?: string;
  MW_RID_GOOGLE_CLIENT_ID?: string;
  MW_RID_GOOGLE_CLIENT_SECRET?: string;
  MW_RID_GOOGLE_REDIRECT_URI?: string;
  MW_RID_GOOGLE_STATE_SECRET?: string;
  MW_RID_GOOGLE_HOSTED_DOMAIN?: string;
  MW_RID_CLIENTS_JSON?: string;
}

export function readEnvValue(env: RidWorkerEnv | undefined, key: keyof RidWorkerEnv): string | undefined {
  const fromBinding = env?.[key];
  if (typeof fromBinding === 'string') {
    return fromBinding;
  }
  if (typeof process !== 'undefined' && process.env && typeof process.env[key] === 'string') {
    return process.env[key];
  }
  return undefined;
}

export function resolveIssuer(
  env: RidWorkerEnv | undefined,
  nodeEnv: string,
  explicitIssuer?: string,
  fallbackOrigin?: string,
): string {
  const configuredIssuer = explicitIssuer ?? readEnvValue(env, 'MW_RID_ISSUER');
  if (nodeEnv === 'production' && !configuredIssuer?.trim()) {
    throw new Error('Fail-closed: MW_RID_ISSUER is required in production.');
  }
  return configuredIssuer?.trim() || fallbackOrigin || 'http://127.0.0.1:4480';
}
