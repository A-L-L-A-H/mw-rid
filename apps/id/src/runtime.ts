import { readEnvValue, resolveIssuer, type RidWorkerEnv } from './config.js';
import {
  createSigningKeyManager,
  type KeyRotationResult,
  type LoadSigningKeysOptions,
  type RotateSigningKeyOptions,
  type SigningKeyManager,
} from './crypto/keys.js';
import { getDefaultPublicClients } from './oidc/clients.js';
import { OidcEngine } from './oidc/engine.js';
import type { OidcClientMetadata } from './oidc/types.js';
import type { RidAppServices } from './routes/context.js';
import { createEmailOtpService, type EmailOtpServiceOptions } from './services/email-otp.js';
import { createGoogleOAuthService, type GoogleOAuthConfig } from './services/google-oauth.js';
import { createJtiRevocationService } from './services/jti-revocation.js';
import { createTenantApiKeyService } from './services/tenant-api-keys.js';
import type { IdentityStore } from './storage/types.js';

export interface BuildRidServicesOptions {
  env?: RidWorkerEnv;
  store: IdentityStore;
  fallbackOrigin?: string;
  issuer?: string;
  defaultAudience?: string;
  nodeEnv?: string;
  bootstrapSecret?: string;
  adminSecret?: string;
  clients?: OidcClientMetadata[];
  keyManager?: SigningKeyManager;
  signingKeyOptions?: LoadSigningKeysOptions;
  otpOptions?: EmailOtpServiceOptions;
  googleOAuthOptions?: GoogleOAuthConfig;
}

function resolveClients(env?: RidWorkerEnv, explicit?: OidcClientMetadata[]): OidcClientMetadata[] {
  if (explicit) {
    return explicit;
  }
  const raw = readEnvValue(env, 'MW_RID_CLIENTS_JSON');
  if (raw && raw.trim().length > 0) {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed as OidcClientMetadata[];
    }
  }
  return getDefaultPublicClients();
}

export async function createRidServicesFromEnv(
  options: BuildRidServicesOptions,
): Promise<RidAppServices> {
  const nodeEnv =
    options.nodeEnv ?? options.otpOptions?.nodeEnv ?? readEnvValue(options.env, 'NODE_ENV') ?? 'development';
  const issuer = resolveIssuer(options.env, nodeEnv, options.issuer, options.fallbackOrigin);
  const defaultAudience =
    options.defaultAudience ?? readEnvValue(options.env, 'MW_RID_DEFAULT_AUDIENCE') ?? 'urn:moonwitness:api';
  const adminSecret = options.adminSecret ?? readEnvValue(options.env, 'MW_RID_ADMIN_SECRET');
  const bootstrapSecret = options.bootstrapSecret ?? readEnvValue(options.env, 'MW_RID_BOOTSTRAP_SECRET');

  const keyManager =
    options.keyManager ??
    (await createSigningKeyManager({
      nodeEnv,
      env: options.env,
      store: options.store,
      ...options.signingKeyOptions,
    }));

  const emailOtpService = createEmailOtpService({
    nodeEnv,
    env: options.env,
    store: options.store,
    ...options.otpOptions,
  });
  const googleOAuthService = createGoogleOAuthService({
    nodeEnv,
    env: options.env,
    ...options.googleOAuthOptions,
  });
  const tenantApiKeyService = createTenantApiKeyService(options.store);
  const jtiRevocationService = createJtiRevocationService(options.store);

  const oidcEngine = new OidcEngine({
    issuer,
    defaultAudience,
    store: options.store,
    keyManager,
    jtiRevocationService,
    clients: resolveClients(options.env, options.clients),
  });

  let rotationChain = Promise.resolve();
  const rotateSigningKeys = (rotateOptions: RotateSigningKeyOptions = {}): Promise<KeyRotationResult> => {
    const next = rotationChain.then(async () => {
      const rotation = await keyManager.rotateKey(rotateOptions);
      await options.store.insertOutboxEvent('jwks.rotated', rotation.activeKid, {
        active_kid: rotation.activeKid,
        previous_kid: rotation.previousKid,
        grace_expires_at: rotation.graceExpiresAt,
        kids: rotation.kids,
      });
      return rotation;
    });
    rotationChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  };

  const expireGraceSigningKey = (): Promise<boolean> => {
    const next = rotationChain.then(() => keyManager.expireGraceKey());
    rotationChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  };

  return {
    issuer,
    nodeEnv,
    adminSecret,
    bootstrapSecret,
    store: options.store,
    keyManager,
    oidcEngine,
    emailOtpService,
    googleOAuthService,
    tenantApiKeyService,
    jtiRevocationService,
    rotateSigningKeys,
    expireGraceSigningKey,
  };
}
