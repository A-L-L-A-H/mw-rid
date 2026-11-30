export type AccountStatus = 'active' | 'disabled';
export type AccountRole = 'platform_owner' | 'member';
export type TenantApiKeyStatus = 'active' | 'revoked';

export type OutboxEventType =
  | 'account.created'
  | 'account.disabled'
  | 'grant.revoked'
  | 'api_key.created'
  | 'api_key.revoked'
  | 'jti.revoked'
  | 'jwks.rotated';

export interface AccountRecord {
  sub: string;
  username: string;
  email: string | null;
  password_hash: string;
  role: AccountRole;
  status: AccountStatus;
  created_at: string;
  updated_at: string;
}

export interface OutboxEventRecord {
  id: number;
  event_type: OutboxEventType;
  subject: string;
  payload: Record<string, unknown>;
  created_at: string;
  acked_at: string | null;
}

export interface ServicePrincipalRecord {
  client_id: string;
  name: string;
  secret_hash: string;
  scopes: string;
  status: AccountStatus;
  created_at: string;
}

export interface FederatedIdentityRecord {
  provider: string;
  provider_sub: string;
  account_sub: string;
  email: string;
  created_at: string;
}

export interface UpsertGoogleAccountResult {
  account: AccountRecord;
  created: boolean;
  linked: boolean;
}

export interface TenantApiKeyRecord {
  id: string;
  tenant_id: string;
  name: string;
  key_prefix: string;
  secret_hash: string;
  scopes: string;
  status: TenantApiKeyStatus;
  expires_at: string | null;
  last_used_at: string | null;
  created_at: string;
  revoked_at: string | null;
}

export interface RevokedJtiRecord {
  seq: number;
  jti: string;
  kid: string | null;
  sub: string | null;
  reason: string | null;
  expires_at: number | null;
  revoked_at: string;
}

export interface OidcStorePayload {
  [key: string]: unknown;
  grantId?: string;
  userCode?: string;
  uid?: string;
  consumed?: number;
}

export interface PersistedSigningKeySlot {
  slot: 'active' | 'previous';
  kid: string;
  encrypted_jwk: string;
  created_at: string;
  grace_expires_at_ms: number | null;
}

export interface IdentityStore {
  ping(): Promise<boolean>;
  initBootstrapSecretHash(secretHash: string): Promise<void>;
  getBootstrapStatus(): Promise<{
    secretHashSet: boolean;
    consumedAt: string | null;
    ownerSub: string | null;
  }>;
  bootstrapPlatformOwner(input: {
    setupSecret: string;
    username: string;
    password: string;
    email?: string;
  }): Promise<AccountRecord>;
  createAccount(input: {
    username: string;
    password: string;
    email?: string;
    role?: AccountRole;
  }): Promise<AccountRecord>;
  findAccountBySub(sub: string): Promise<AccountRecord | undefined>;
  findAccountByUsername(username: string): Promise<AccountRecord | undefined>;
  findAccountByEmail(email: string): Promise<AccountRecord | undefined>;
  updateAccountPassword(sub: string, newPassword: string): Promise<boolean>;
  upsertGoogleAccount(input: {
    googleSub: string;
    email: string;
    name?: string;
  }): Promise<UpsertGoogleAccountResult>;
  createTenantApiKey(input: {
    id: string;
    tenantId: string;
    name: string;
    keyPrefix: string;
    secretHash: string;
    scopes: string[];
    expiresAt: string | null;
    createdAt?: string;
  }): Promise<TenantApiKeyRecord>;
  findTenantApiKeyBySecretHash(secretHash: string): Promise<TenantApiKeyRecord | undefined>;
  findTenantApiKeyById(id: string): Promise<TenantApiKeyRecord | undefined>;
  listTenantApiKeys(tenantId: string): Promise<TenantApiKeyRecord[]>;
  touchTenantApiKeyLastUsed(id: string, usedAtIso: string): Promise<boolean>;
  revokeTenantApiKey(id: string, tenantId?: string): Promise<boolean>;
  registerServicePrincipal(input: {
    name: string;
    clientId: string;
    clientSecret: string;
    scopes: string[];
  }): Promise<ServicePrincipalRecord>;
  findServicePrincipal(clientId: string): Promise<ServicePrincipalRecord | undefined>;
  insertOutboxEvent(
    eventType: OutboxEventType,
    subject: string,
    payload: Record<string, unknown>,
  ): Promise<number>;
  listOutboxEvents(onlyUnacked?: boolean): Promise<OutboxEventRecord[]>;
  ackOutboxEvent(eventId: number): Promise<boolean>;
  revokeJti(input: {
    jti: string;
    kid?: string | null;
    sub?: string | null;
    reason?: string | null;
    expiresAt?: number | null;
    revokedAt?: string;
  }): Promise<{ record: RevokedJtiRecord; created: boolean }>;
  findRevokedJti(jti: string): Promise<RevokedJtiRecord | undefined>;
  isJtiRevoked(jti: string): Promise<boolean>;
  listRevokedJtis(options?: {
    sinceSeq?: number;
    sinceRevokedAt?: string;
    limit?: number;
    includeExpired?: boolean;
    nowEpochSeconds?: number;
  }): Promise<RevokedJtiRecord[]>;
  pruneExpiredRevokedJtis(nowEpochSeconds?: number): Promise<number>;
  consumeOtpNonce(nonce: string, expiresAtMs: number, nowMs: number): Promise<boolean>;
  upsertOidcRecord(
    kind: string,
    id: string,
    payload: OidcStorePayload,
    expiresInSeconds?: number,
  ): Promise<void>;
  findOidcRecord(kind: string, id: string, nowEpochSeconds?: number): Promise<OidcStorePayload | undefined>;
  findOidcRecordByUid(kind: string, uid: string, nowEpochSeconds?: number): Promise<OidcStorePayload | undefined>;
  consumeOidcRecord(kind: string, id: string, nowEpochSeconds?: number): Promise<boolean>;
  destroyOidcRecord(kind: string, id: string): Promise<void>;
  revokeOidcGrant(grantId: string): Promise<void>;
  loadSigningKeySlots(): Promise<PersistedSigningKeySlot[]>;
  saveSigningKeySlots(slots: PersistedSigningKeySlot[]): Promise<void>;
  close(): Promise<void>;
}
