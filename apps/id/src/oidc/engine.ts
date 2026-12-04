import { randomBytes, randomUUID } from 'node:crypto';
import { getDefaultPublicClients } from './clients.js';
import type { SigningKeyManager } from '../crypto/keys.js';
import { verifyPassword, verifySecretSha256 } from '../crypto/passwords.js';
import type { JtiRevocationService } from '../services/jti-revocation.js';
import type { IdentityStore } from '../storage/types.js';
import {
  constantTimeTextEquals,
  extractBasicOrFormCredentials,
  mintAccessToken,
  mintIdToken,
  sha256Base64Url,
  verifyBearerUserInfoToken,
} from './tokens.js';
import {
  OidcError,
  type AuthorizationCodeRecord,
  type DeviceCodeRecord,
  type InteractionRecord,
  type OidcClientMetadata,
  type RefreshTokenRecord,
} from './types.js';

const DEVICE_CODE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';
const DEVICE_AUTHORIZATION_DEFAULT_INTERVAL = 5;
const DEVICE_CODE_TTL_SECONDS = 600;
const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';

function generateUserCode(): string {
  const bytes = randomBytes(8);
  let code = '';
  for (let i = 0; i < 8; i++) {
    if (i === 4) code += '-';
    code += USER_CODE_ALPHABET[bytes[i] % USER_CODE_ALPHABET.length];
  }
  return code;
}

export interface OidcEngineOptions {
  issuer: string;
  defaultAudience: string;
  store: IdentityStore;
  keyManager: SigningKeyManager;
  jtiRevocationService: JtiRevocationService;
  clients?: OidcClientMetadata[];
}

interface ParsedAuthorizationParams extends Record<string, string | undefined> {
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
}

function readParam(params: URLSearchParams, name: string, fallback = ''): string {
  return params.get(name)?.trim() || fallback;
}

function parseAuthorizationParams(params: URLSearchParams): ParsedAuthorizationParams {
  return {
    client_id: readParam(params, 'client_id'),
    redirect_uri: readParam(params, 'redirect_uri'),
    scope: readParam(params, 'scope', 'openid'),
    state: readParam(params, 'state'),
    nonce: readParam(params, 'nonce') || undefined,
    resource: readParam(params, 'resource') || undefined,
    code_challenge: readParam(params, 'code_challenge'),
  };
}

interface AuthorizationCodeGrantInput {
  code: string;
  clientId: string;
  redirectUri: string;
  codeVerifier: string;
}

function readAuthorizationCodeGrant(form: URLSearchParams): AuthorizationCodeGrantInput {
  return {
    code: readParam(form, 'code'),
    clientId: readParam(form, 'client_id'),
    redirectUri: readParam(form, 'redirect_uri'),
    codeVerifier: readParam(form, 'code_verifier'),
  };
}

function assertAuthorizationRequest(
  clientMap: Map<string, OidcClientMetadata>,
  params: ParsedAuthorizationParams,
  raw: URLSearchParams,
): void {
  const client = clientMap.get(params.client_id);
  if (!client) {
    throw new OidcError('invalid_client', 'Unknown OAuth client_id.');
  }
  if (!params.redirect_uri || !(client.redirect_uris ?? []).includes(params.redirect_uri)) {
    throw new OidcError('invalid_redirect_uri', 'Redirect URI does not match allowlist.');
  }
  if ((raw.get('response_type') ?? '').trim() !== 'code') {
    throw new OidcError('unsupported_response_type', 'Only response_type=code is supported.');
  }
  if ((raw.get('code_challenge_method') ?? '').trim() !== 'S256' || !params.code_challenge) {
    throw new OidcError('invalid_request', 'PKCE S256 code_challenge is required.');
  }
}

const ALLOWED_SCOPES = ['openid', 'profile', 'email', 'offline_access', 'api:read', 'api:write'];

export class OidcEngine {
  private readonly clientMap: Map<string, OidcClientMetadata>;

  constructor(private readonly opts: OidcEngineOptions) {
    const clients = opts.clients ?? getDefaultPublicClients();
    this.clientMap = new Map(clients.map((c) => [c.client_id, c]));
  }

  public getDiscoveryDocument(): Record<string, unknown> {
    const base = this.opts.issuer.replace(/\/+$/, '');
    return {
      issuer: this.opts.issuer,
      authorization_endpoint: `${base}/auth`,
      token_endpoint: `${base}/token`,
      jwks_uri: `${base}/jwks`,
      userinfo_endpoint: `${base}/me`,
      revocation_endpoint: `${base}/token/revocation`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials', DEVICE_CODE_GRANT_TYPE],
      device_authorization_endpoint: `${base}/device_authorization`,
      verification_uri: `${base}/device`,
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
      scopes_supported: ALLOWED_SCOPES,
    };
  }

  public async startAuthorization(params: URLSearchParams): Promise<{ uid: string; redirectTo: string }> {
    const parsed = this.validateAuthorizationParams(params);
    const uid = randomUUID();
    const interaction: InteractionRecord = { uid, params: parsed };
    await this.opts.store.upsertOidcRecord('Interaction', uid, { ...interaction, uid }, 600);
    return { uid, redirectTo: `/interaction/${uid}` };
  }

  private validateAuthorizationParams(params: URLSearchParams): InteractionRecord['params'] {
    const parsed = parseAuthorizationParams(params);
    assertAuthorizationRequest(this.clientMap, parsed, params);
    return {
      ...parsed,
      scope: parsed.scope ?? 'openid',
      state: parsed.state ?? '',
      resource: parsed.resource ?? this.opts.defaultAudience,
      code_challenge_method: 'S256',
    };
  }

  public async getInteraction(uid: string): Promise<InteractionRecord> {
    const raw = await this.opts.store.findOidcRecord('Interaction', uid);
    if (!raw) {
      throw new OidcError('invalid_interaction', 'Interaction session not found or expired.', 404);
    }
    return raw as unknown as InteractionRecord;
  }

  public async submitInteractionLogin(
    uid: string,
    username: string,
    password: string,
  ): Promise<{ redirectTo: string }> {
    const interaction = await this.getInteraction(uid);
    const account = await this.opts.store.findAccountByUsername(username);
    if (!account || account.status !== 'active' || !verifyPassword(password, account.password_hash)) {
      throw new OidcError('invalid_credentials', 'Invalid username or password.', 401);
    }

    const grantId = randomUUID();
    const code = randomBytes(32).toString('base64url');
    const authCodeRecord: AuthorizationCodeRecord = {
      code,
      grantId,
      uid,
      accountId: account.sub,
      clientId: interaction.params.client_id,
      redirectUri: interaction.params.redirect_uri,
      scope: interaction.params.scope,
      resource: interaction.params.resource,
      nonce: interaction.params.nonce,
      codeChallenge: interaction.params.code_challenge,
      codeChallengeMethod: 'S256',
    };

    await this.opts.store.upsertOidcRecord('AuthorizationCode', code, { ...authCodeRecord, grantId, uid }, 300);
    await this.opts.store.upsertOidcRecord('Interaction', uid, { ...interaction, authorizationCode: code, uid }, 300);
    return { redirectTo: `/auth/${uid}` };
  }

  public async resumeAuthorization(uid: string): Promise<string> {
    const interaction = await this.getInteraction(uid);
    if (!interaction.authorizationCode) {
      throw new OidcError('interaction_incomplete', 'Login interaction has not completed.', 400);
    }
    await this.opts.store.destroyOidcRecord('Interaction', uid);
    const callbackUrl = new URL(interaction.params.redirect_uri);
    callbackUrl.searchParams.set('code', interaction.authorizationCode);
    if (interaction.params.state) {
      callbackUrl.searchParams.set('state', interaction.params.state);
    }
    return callbackUrl.toString();
  }

  public async exchangeAuthorizationCode(form: URLSearchParams): Promise<Record<string, unknown>> {
    const { code, clientId, redirectUri, codeVerifier } = readAuthorizationCodeGrant(form);

    const record = await this.verifyAuthorizationCodeGrant(code, clientId, redirectUri, codeVerifier);
    const consumed = await this.opts.store.consumeOidcRecord('AuthorizationCode', code);
    if (!consumed) {
      await this.opts.store.revokeOidcGrant(record.grantId);
      throw new OidcError('invalid_grant', 'Authorization code already consumed.');
    }

    const audience = form.get('resource')?.trim() || record.resource || this.opts.defaultAudience;
    return this.issueTokenBundle({
      grantId: record.grantId,
      accountId: record.accountId,
      clientId: record.clientId,
      scope: record.scope,
      audience,
      nonce: record.nonce,
    });
  }

  private async verifyAuthorizationCodeGrant(
    code: string,
    clientId: string,
    redirectUri: string,
    codeVerifier: string,
  ): Promise<AuthorizationCodeRecord> {
    const raw = await this.opts.store.findOidcRecord('AuthorizationCode', code);
    if (!raw) {
      throw new OidcError('invalid_grant', 'Authorization code is invalid or expired.');
    }
    const record = raw as unknown as AuthorizationCodeRecord & { consumed?: number };
    if (record.consumed !== undefined) {
      await this.opts.store.revokeOidcGrant(record.grantId);
      throw new OidcError('invalid_grant', 'Authorization code already consumed.');
    }
    if (record.clientId !== clientId || record.redirectUri !== redirectUri) {
      throw new OidcError('invalid_grant', 'Client or redirect_uri mismatch.');
    }
    if (!constantTimeTextEquals(sha256Base64Url(codeVerifier), record.codeChallenge)) {
      throw new OidcError('invalid_grant', 'PKCE code_verifier verification failed.');
    }
    return record;
  }

  public async exchangeRefreshToken(form: URLSearchParams): Promise<Record<string, unknown>> {
    const refreshToken = readParam(form, 'refresh_token');
    const clientId = readParam(form, 'client_id');
    if (!refreshToken) {
      throw new OidcError('invalid_request', 'refresh_token is required.');
    }

    const raw = await this.opts.store.findOidcRecord('RefreshToken', refreshToken);
    if (!raw) {
      throw new OidcError('invalid_grant', 'Refresh token is invalid or expired.');
    }
    const record = raw as unknown as RefreshTokenRecord & { consumed?: number };
    if (clientId && record.clientId !== clientId) {
      throw new OidcError('invalid_grant', 'Client mismatch on refresh token.');
    }

    const consumed = await this.opts.store.consumeOidcRecord('RefreshToken', refreshToken);
    if (!consumed || record.consumed !== undefined) {
      await this.opts.store.revokeOidcGrant(record.grantId);
      throw new OidcError('invalid_grant', 'Refresh token replay detected; grant revoked.');
    }

    const audience = form.get('resource')?.trim() || record.resource;
    return this.issueTokenBundle({
      grantId: record.grantId,
      accountId: record.accountId,
      clientId: record.clientId,
      scope: record.scope,
      audience,
    });
  }

  private async issueTokenBundle(input: {
    grantId: string;
    accountId: string;
    clientId: string;
    scope: string;
    audience: string;
    nonce?: string;
  }): Promise<Record<string, unknown>> {
    const account = await this.opts.store.findAccountBySub(input.accountId);
    if (!account || account.status !== 'active') {
      throw new OidcError('invalid_grant', 'Account is unavailable.');
    }

    const accessToken = await mintAccessToken(this.opts.keyManager, this.opts.issuer, {
      sub: account.sub,
      clientId: input.clientId,
      scope: input.scope,
      audience: input.audience,
    });

    const nextRefreshToken = randomBytes(32).toString('base64url');
    const refreshPayload: RefreshTokenRecord = {
      token: nextRefreshToken,
      grantId: input.grantId,
      accountId: account.sub,
      clientId: input.clientId,
      scope: input.scope,
      resource: input.audience,
    };
    await this.opts.store.upsertOidcRecord(
      'RefreshToken',
      nextRefreshToken,
      { ...refreshPayload, grantId: input.grantId },
      86400 * 14,
    );

    const response: Record<string, unknown> = {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 900,
      scope: input.scope,
      refresh_token: nextRefreshToken,
    };
    if (input.scope.split(/\s+/).includes('openid')) {
      response.id_token = await mintIdToken(this.opts.keyManager, this.opts.issuer, {
        account,
        clientId: input.clientId,
        nonce: input.nonce,
      });
    }
    return response;
  }

  public async exchangeClientCredentials(
    form: URLSearchParams,
    authorizationHeader?: string,
  ): Promise<Record<string, unknown>> {
    const creds = extractBasicOrFormCredentials(form, authorizationHeader);
    if (!creds) {
      throw new OidcError('invalid_client', 'Client authentication failed.', 401);
    }
    const principal = await this.opts.store.findServicePrincipal(creds.clientId);
    if (!principal || principal.status !== 'active' || !verifySecretSha256(creds.clientSecret, principal.secret_hash)) {
      throw new OidcError('invalid_client', 'Invalid client credentials.', 401);
    }

    const allowedScopes = new Set(principal.scopes.split(/\s+/).filter(Boolean));
    const requestedScopes = (form.get('scope') ?? principal.scopes).split(/\s+/).filter(Boolean);
    for (const s of requestedScopes) {
      if (!allowedScopes.has(s)) {
        throw new OidcError('invalid_scope', `Scope "${s}" is not granted to client.`);
      }
    }

    const scope = requestedScopes.join(' ');
    const audience = form.get('resource')?.trim() || this.opts.defaultAudience;
    const accessToken = await mintAccessToken(this.opts.keyManager, this.opts.issuer, {
      sub: principal.client_id,
      clientId: principal.client_id,
      scope,
      audience,
    });
    return { access_token: accessToken, token_type: 'Bearer', expires_in: 900, scope };
  }

  public async getUserInfo(authorizationHeader?: string): Promise<Record<string, unknown>> {
    const sub = await verifyBearerUserInfoToken(
      this.opts.keyManager,
      this.opts.jtiRevocationService,
      this.opts.issuer,
      authorizationHeader,
    );
    const account = await this.opts.store.findAccountBySub(sub);
    if (!account || account.status !== 'active') {
      throw new OidcError('invalid_token', 'Account not found.', 401);
    }
    return {
      sub: account.sub,
      preferred_username: account.username,
      email: account.email ?? undefined,
      role: account.role,
    };
  }

  public async revokeToken(token: string): Promise<void> {
    const trimmed = token.trim();
    if (!trimmed) {
      return;
    }
    const refresh = await this.opts.store.findOidcRecord('RefreshToken', trimmed);
    if (refresh && typeof refresh.grantId === 'string') {
      await this.opts.store.revokeOidcGrant(refresh.grantId);
      return;
    }
    if (trimmed.split('.').length === 3) {
      try {
        await this.opts.jtiRevocationService.revoke({ token: trimmed, reason: 'oauth_token_revocation' });
      } catch {
        // RFC 7009 returns 200 even if token is unrecognized/unparseable.
      }
    }
  }

  public async startDeviceAuthorization(form: URLSearchParams): Promise<{
    device_code: string;
    user_code: string;
    verification_uri: string;
    verification_uri_complete: string;
    expires_in: number;
    interval: number;
  }> {
    const clientId = readParam(form, 'client_id');
    const client = this.clientMap.get(clientId);
    if (!client) {
      throw new OidcError('invalid_client', 'Unknown OAuth client_id.');
    }
    if (!(client.grant_types ?? ['authorization_code']).includes(DEVICE_CODE_GRANT_TYPE)) {
      throw new OidcError('unauthorized_client', 'Client is not allowed to use the device grant.');
    }
    const requestedScope = readParam(form, 'scope', 'openid').split(/\s+/).filter(Boolean);
    const allowedScopes = (client.scope ?? 'openid').split(/\s+/).filter(Boolean);
    const scope = requestedScope.filter((s) => allowedScopes.includes(s)).join(' ') || 'openid';

    const deviceCode = randomBytes(32).toString('base64url');
    const userCode = generateUserCode();
    const grantId = randomUUID();
    const record: DeviceCodeRecord = {
      deviceCode,
      grantId,
      clientId,
      scope,
      resource: this.opts.defaultAudience,
      userCode,
      status: 'pending',
      interval: DEVICE_AUTHORIZATION_DEFAULT_INTERVAL,
    };
    await this.opts.store.upsertOidcRecord('DeviceCode', deviceCode, { ...record, deviceCode, uid: userCode }, DEVICE_CODE_TTL_SECONDS);

    const base = this.opts.issuer.replace(/\/+$/, '');
    return {
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: `${base}/device`,
      verification_uri_complete: `${base}/device?user_code=${userCode}`,
      expires_in: DEVICE_CODE_TTL_SECONDS,
      interval: DEVICE_AUTHORIZATION_DEFAULT_INTERVAL,
    };
  }

  public async getPendingDeviceAuthorization(userCode: string): Promise<DeviceCodeRecord | null> {
    const raw = await this.opts.store.findOidcRecordByUid('DeviceCode', userCode);
    if (!raw) return null;
    const record = raw as unknown as DeviceCodeRecord;
    return record.status === 'pending' ? record : null;
  }

  public async loginAndApproveDeviceAuthorization(
    userCode: string,
    username: string,
    password: string,
  ): Promise<boolean> {
    const pending = await this.getPendingDeviceAuthorization(userCode);
    if (!pending) return false;
    const account = await this.opts.store.findAccountByUsername(username);
    if (!account || account.status !== 'active' || !verifyPassword(password, account.password_hash)) {
      throw new OidcError('invalid_credentials', 'Invalid username or password.', 401);
    }
    return this.approveDeviceAuthorization(userCode, account.sub);
  }

  public async approveDeviceAuthorization(userCode: string, accountId: string): Promise<boolean> {
    const record = await this.getPendingDeviceAuthorization(userCode);
    if (!record) return false;
    await this.opts.store.upsertOidcRecord('DeviceCode', record.deviceCode, {
      ...record,
      uid: userCode,
      status: 'authorized',
      accountId,
    }, DEVICE_CODE_TTL_SECONDS);
    return true;
  }

  public async denyDeviceAuthorization(userCode: string): Promise<boolean> {
    const record = await this.getPendingDeviceAuthorization(userCode);
    if (!record) return false;
    await this.opts.store.upsertOidcRecord('DeviceCode', record.deviceCode, {
      ...record,
      uid: userCode,
      status: 'denied',
    }, DEVICE_CODE_TTL_SECONDS);
    return true;
  }

  public async exchangeDeviceCode(form: URLSearchParams): Promise<Record<string, unknown>> {
    const deviceCode = readParam(form, 'device_code');
    const clientId = readParam(form, 'client_id');
    if (!deviceCode || !clientId) {
      throw new OidcError('invalid_request', 'device_code and client_id are required.');
    }
    const raw = await this.opts.store.findOidcRecord('DeviceCode', deviceCode);
    if (!raw) {
      throw new OidcError('expired_token', 'Device code is invalid or expired.');
    }
    const record = raw as unknown as DeviceCodeRecord;
    if (record.clientId !== clientId) {
      throw new OidcError('invalid_grant', 'Client mismatch on device code.');
    }

    if (record.status === 'denied') {
      throw new OidcError('access_denied', 'User denied the device authorization request.');
    }
    if (record.status === 'expired') {
      throw new OidcError('expired_token', 'Device code expired.');
    }
    if (record.status === 'pending') {
      const now = Date.now();
      if (record.lastPolledAt && now - record.lastPolledAt < record.interval * 1000) {
        throw new OidcError('slow_down', 'Poll faster than the requested interval.');
      }
      await this.opts.store.upsertOidcRecord('DeviceCode', deviceCode, {
        ...record,
        uid: record.userCode,
        lastPolledAt: now,
      }, DEVICE_CODE_TTL_SECONDS);
      throw new OidcError('authorization_pending', 'User has not yet approved the request.');
    }

    // authorized
    if (record.accessTokenIssued) {
      throw new OidcError('invalid_grant', 'Device code already used; grant revoked.');
    }
    await this.opts.store.upsertOidcRecord('DeviceCode', deviceCode, {
      ...record,
      accessTokenIssued: true,
    }, DEVICE_CODE_TTL_SECONDS);
    if (!record.accountId) {
      throw new OidcError('invalid_grant', 'Device authorization lacks an account.');
    }
    return this.issueTokenBundle({
      grantId: record.grantId,
      accountId: record.accountId,
      clientId: record.clientId,
      scope: record.scope,
      audience: record.resource,
    });
  }
}
