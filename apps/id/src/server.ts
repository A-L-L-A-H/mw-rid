import { randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { getRequestListener } from '@hono/node-server';
import { createRidApp } from './app.js';
import type {
  KeyRotationResult,
  LoadSigningKeysOptions,
  RotateSigningKeyOptions,
  SigningKeyManager,
} from './crypto/keys.js';
import { createNodeSigningKeyManager } from './crypto/keys-node.js';
import { hashSecretSha256 } from './crypto/passwords.js';
import { resolveIssuer } from './config.js';
import type { OidcClientMetadata } from './oidc/types.js';
import { createRidServicesFromEnv } from './runtime.js';
import type { EmailOtpServiceOptions } from './services/email-otp.js';
import type { GoogleOAuthConfig } from './services/google-oauth.js';
import type { JtiRevocationService } from './services/jti-revocation.js';
import { IdentityDatabase } from './storage/sqlite.js';

export interface RidServerOptions {
  port?: number;
  host?: string;
  issuer?: string;
  dbPath?: string;
  bootstrapSecret?: string;
  adminSecret?: string;
  defaultAudience?: string;
  clients?: OidcClientMetadata[];
  cookieKeys?: string[];
  signingKeyOptions?: LoadSigningKeysOptions;
  signingKeyManager?: SigningKeyManager;
  nodeEnv?: string;
  otpOptions?: EmailOtpServiceOptions;
  googleOAuthOptions?: GoogleOAuthConfig;
}

export interface RunningRidServer {
  server: Server;
  url: string;
  port: number;
  identityDb: IdentityDatabase;
  bootstrapSecret: string;
  keyManager: SigningKeyManager;
  jtiRevocationService: JtiRevocationService;
  rotateSigningKeys: (options?: RotateSigningKeyOptions) => Promise<KeyRotationResult>;
  expireGraceSigningKey: () => Promise<boolean>;
  close: () => Promise<void>;
}

interface ServerConfig {
  host: string;
  requestedPort: number;
  nodeEnv: string;
}

function resolveNodeEnv(options: RidServerOptions): string {
  return options.nodeEnv ?? options.otpOptions?.nodeEnv ?? process.env.NODE_ENV ?? 'development';
}

function resolveServerConfig(options: RidServerOptions): ServerConfig {
  return {
    host: options.host ?? '127.0.0.1',
    requestedPort: options.port ?? Number(process.env.MW_RID_PORT ?? 4480),
    nodeEnv: resolveNodeEnv(options),
  };
}

async function prepareIdentityDatabase(options: RidServerOptions): Promise<{
  identityDb: IdentityDatabase;
  bootstrapSecret: string;
}> {
  const identityDb = new IdentityDatabase(options.dbPath ?? process.env.MW_RID_DB_PATH ?? ':memory:');
  const bootstrapSecret =
    options.bootstrapSecret ?? process.env.MW_RID_BOOTSTRAP_SECRET ?? randomBytes(32).toString('base64url');
  await identityDb.initBootstrapSecretHash(hashSecretSha256(bootstrapSecret));
  return { identityDb, bootstrapSecret };
}

async function resolveNodeKeyManager(
  options: RidServerOptions,
  identityDb: IdentityDatabase,
  nodeEnv: string,
): Promise<SigningKeyManager> {
  return (
    options.signingKeyManager ??
    (await createNodeSigningKeyManager({ nodeEnv, store: identityDb, ...options.signingKeyOptions }))
  );
}

async function bindListeningServer(
  host: string,
  requestedPort: number,
): Promise<{ server: Server; actualPort: number }> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(requestedPort, host, () => resolve()));
  const address = server.address();
  const actualPort = typeof address === 'object' && address ? address.port : requestedPort;
  return { server, actualPort };
}

export async function startRidServer(options: RidServerOptions = {}): Promise<RunningRidServer> {
  const runtime = resolveServerConfig(options);
  resolveIssuer(undefined, runtime.nodeEnv, options.issuer ?? process.env.MW_RID_ISSUER);

  const { identityDb, bootstrapSecret } = await prepareIdentityDatabase(options);
  const { server, actualPort } = await bindListeningServer(runtime.host, runtime.requestedPort);
  const baseUrl = `http://${runtime.host}:${actualPort}`;
  const issuer = resolveIssuer(
    undefined,
    runtime.nodeEnv,
    options.issuer ?? process.env.MW_RID_ISSUER,
    baseUrl,
  );

  const keyManager = await resolveNodeKeyManager(options, identityDb, runtime.nodeEnv);
  const services = await createRidServicesFromEnv({
    store: identityDb,
    issuer,
    defaultAudience: options.defaultAudience ?? process.env.MW_RID_DEFAULT_AUDIENCE,
    nodeEnv: runtime.nodeEnv,
    bootstrapSecret,
    adminSecret: options.adminSecret,
    clients: options.clients,
    keyManager,
    otpOptions: options.otpOptions,
    googleOAuthOptions: options.googleOAuthOptions,
  });

  server.on('request', getRequestListener(createRidApp(services).fetch));

  return {
    server,
    url: baseUrl,
    port: actualPort,
    identityDb,
    bootstrapSecret,
    keyManager,
    jtiRevocationService: services.jtiRevocationService,
    rotateSigningKeys: services.rotateSigningKeys,
    expireGraceSigningKey: services.expireGraceSigningKey,
    close: async () => {
      await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
      await identityDb.close();
    },
  };
}
