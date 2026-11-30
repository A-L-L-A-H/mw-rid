import { randomBytes, randomUUID } from 'node:crypto';
import { hashPassword, verifySecretSha256 } from '../crypto/passwords.js';
import { SqlAdminStore } from './sql-admin-store.js';
import { SqlOidcStore } from './sql-oidc-store.js';
import type { SqlRunner } from './sql-runner.js';
import { SqlSecurityStore } from './sql-security-store.js';
import type {
  AccountRecord,
  AccountRole,
  FederatedIdentityRecord,
  IdentityStore,
  OidcStorePayload,
  OutboxEventRecord,
  OutboxEventType,
  PersistedSigningKeySlot,
  RevokedJtiRecord,
  ServicePrincipalRecord,
  TenantApiKeyRecord,
  UpsertGoogleAccountResult,
} from './types.js';

function sanitizeUsernameBase(email: string, name?: string): string {
  const raw = (email.split('@')[0] || name || 'user')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 24);
  return raw || 'user';
}

export class SqlIdentityStore implements IdentityStore {
  private readonly oidc: SqlOidcStore;
  private readonly security: SqlSecurityStore;
  private readonly admin: SqlAdminStore;

  constructor(protected readonly runner: SqlRunner) {
    this.oidc = new SqlOidcStore(runner);
    this.security = new SqlSecurityStore(runner);
    this.admin = new SqlAdminStore(runner);
  }

  async ping(): Promise<boolean> {
    const row = await this.runner.queryOne<{ ok: number }>('SELECT 1 AS ok');
    return row?.ok === 1;
  }

  async initBootstrapSecretHash(secretHash: string): Promise<void> {
    await this.runner.run(
      `INSERT OR IGNORE INTO bootstrap_state (id, secret_hash, consumed_at, owner_sub)
       VALUES (1, ?, NULL, NULL)`,
      [secretHash],
    );
  }

  async getBootstrapStatus(): Promise<{
    secretHashSet: boolean;
    consumedAt: string | null;
    ownerSub: string | null;
  }> {
    const state = await this.runner.queryOne<{ secret_hash: string | null; consumed_at: string | null; owner_sub: string | null }>(
      'SELECT secret_hash, consumed_at, owner_sub FROM bootstrap_state WHERE id = 1',
    );
    return {
      secretHashSet: Boolean(state?.secret_hash),
      consumedAt: state?.consumed_at ?? null,
      ownerSub: state?.owner_sub ?? null,
    };
  }

  async bootstrapPlatformOwner(input: {
    setupSecret: string;
    username: string;
    password: string;
    email?: string;
  }): Promise<AccountRecord> {
    const state = await this.runner.queryOne<{ secret_hash: string; consumed_at: string | null }>(
      'SELECT secret_hash, consumed_at FROM bootstrap_state WHERE id = 1',
    );
    if (!state) {
      throw new Error('BOOTSTRAP_UNAVAILABLE');
    }
    if (state.consumed_at !== null) {
      throw new Error('BOOTSTRAP_ALREADY_CONSUMED');
    }
    if (!verifySecretSha256(input.setupSecret, state.secret_hash)) {
      throw new Error('BOOTSTRAP_INVALID_SECRET');
    }

    const now = new Date().toISOString();
    const sub = `rid_${randomUUID()}`;
    const passwordHash = hashPassword(input.password);
    const email = input.email ?? null;
    const claim = await this.runner.run(
      'UPDATE bootstrap_state SET consumed_at = ?, owner_sub = ? WHERE id = 1 AND consumed_at IS NULL',
      [now, sub],
    );
    if (claim.changes === 0) {
      throw new Error('BOOTSTRAP_ALREADY_CONSUMED');
    }

    await this.runner.batch([
      {
        sql: `INSERT INTO accounts (sub, username, email, password_hash, role, status, created_at, updated_at)
              VALUES (?, ?, ?, ?, 'platform_owner', 'active', ?, ?)`,
        params: [sub, input.username, email, passwordHash, now, now],
      },
      {
        sql: `INSERT INTO identity_outbox (event_type, subject, payload, created_at, acked_at)
              VALUES ('account.created', ?, ?, ?, NULL)`,
        params: [
          sub,
          JSON.stringify({ sub, username: input.username, role: 'platform_owner', status: 'active' }),
          now,
        ],
      },
    ]);

    return {
      sub,
      username: input.username,
      email,
      password_hash: passwordHash,
      role: 'platform_owner',
      status: 'active',
      created_at: now,
      updated_at: now,
    };
  }

  async createAccount(input: {
    username: string;
    password: string;
    email?: string;
    role?: AccountRole;
  }): Promise<AccountRecord> {
    const now = new Date().toISOString();
    const sub = `rid_${randomUUID()}`;
    const passwordHash = hashPassword(input.password);
    const role: AccountRole = input.role ?? 'member';
    const email = input.email ?? null;

    await this.runner.batch([
      {
        sql: `INSERT INTO accounts (sub, username, email, password_hash, role, status, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`,
        params: [sub, input.username, email, passwordHash, role, now, now],
      },
      {
        sql: `INSERT INTO identity_outbox (event_type, subject, payload, created_at, acked_at)
              VALUES ('account.created', ?, ?, ?, NULL)`,
        params: [sub, JSON.stringify({ sub, username: input.username, role, status: 'active' }), now],
      },
    ]);

    return {
      sub,
      username: input.username,
      email,
      password_hash: passwordHash,
      role,
      status: 'active',
      created_at: now,
      updated_at: now,
    };
  }

  findAccountBySub(sub: string): Promise<AccountRecord | undefined> {
    return this.runner.queryOne<AccountRecord>('SELECT * FROM accounts WHERE sub = ? LIMIT 1', [sub]);
  }

  findAccountByUsername(username: string): Promise<AccountRecord | undefined> {
    return this.runner.queryOne<AccountRecord>('SELECT * FROM accounts WHERE username = ? LIMIT 1', [username]);
  }

  findAccountByEmail(email: string): Promise<AccountRecord | undefined> {
    const normalized = email.trim().toLowerCase();
    if (!normalized) {
      return Promise.resolve(undefined);
    }
    return this.runner.queryOne<AccountRecord>('SELECT * FROM accounts WHERE LOWER(email) = ? LIMIT 1', [normalized]);
  }

  async updateAccountPassword(sub: string, newPassword: string): Promise<boolean> {
    const now = new Date().toISOString();
    const passwordHash = hashPassword(newPassword);
    const res = await this.runner.run(
      'UPDATE accounts SET password_hash = ?, updated_at = ? WHERE sub = ?',
      [passwordHash, now, sub],
    );
    return res.changes > 0;
  }

  async upsertGoogleAccount(input: {
    googleSub: string;
    email: string;
    name?: string;
  }): Promise<UpsertGoogleAccountResult> {
    const googleSub = input.googleSub.trim();
    const email = input.email.trim().toLowerCase();
    if (!googleSub || !email) {
      throw new Error('googleSub and email are required.');
    }

    const now = new Date().toISOString();
    const existingFed = await this.runner.queryOne<FederatedIdentityRecord>(
      'SELECT * FROM federated_identities WHERE provider = ? AND provider_sub = ?',
      ['google', googleSub],
    );
    if (existingFed) {
      return this.syncExistingGoogleAccount(existingFed, googleSub, email, now);
    }

    const existingByEmail = await this.findAccountByEmail(email);
    if (existingByEmail) {
      if (existingByEmail.status !== 'active') {
        throw new Error('ACCOUNT_DISABLED');
      }
      await this.runner.run(
        `INSERT INTO federated_identities (provider, provider_sub, account_sub, email, created_at)
         VALUES ('google', ?, ?, ?, ?)`,
        [googleSub, existingByEmail.sub, email, now],
      );
      return { account: existingByEmail, created: false, linked: true };
    }

    return this.createGoogleFederatedAccount(googleSub, email, input.name, now);
  }

  private async syncExistingGoogleAccount(
    existingFed: FederatedIdentityRecord,
    googleSub: string,
    email: string,
    now: string,
  ): Promise<UpsertGoogleAccountResult> {
    const account = await this.findAccountBySub(existingFed.account_sub);
    if (!account) {
      throw new Error('FEDERATED_ACCOUNT_MISSING');
    }
    if (account.status !== 'active') {
      throw new Error('ACCOUNT_DISABLED');
    }
    if (account.email !== email) {
      await this.runner.batch([
        { sql: 'UPDATE accounts SET email = ?, updated_at = ? WHERE sub = ?', params: [email, now, account.sub] },
        {
          sql: 'UPDATE federated_identities SET email = ? WHERE provider = ? AND provider_sub = ?',
          params: [email, 'google', googleSub],
        },
      ]);
      account.email = email;
      account.updated_at = now;
    }
    return { account, created: false, linked: false };
  }

  private async createGoogleFederatedAccount(
    googleSub: string,
    email: string,
    name: string | undefined,
    now: string,
  ): Promise<UpsertGoogleAccountResult> {
    const base = sanitizeUsernameBase(email, name);
    const taken = await this.findAccountByUsername(base);
    const username = taken ? `${base}_${randomBytes(4).toString('hex')}` : base;
    const sub = `rid_${randomUUID()}`;
    const passwordHash = hashPassword(randomBytes(32).toString('base64url'));

    await this.runner.batch([
      {
        sql: `INSERT INTO accounts (sub, username, email, password_hash, role, status, created_at, updated_at)
              VALUES (?, ?, ?, ?, 'member', 'active', ?, ?)`,
        params: [sub, username, email, passwordHash, now, now],
      },
      {
        sql: `INSERT INTO federated_identities (provider, provider_sub, account_sub, email, created_at)
              VALUES ('google', ?, ?, ?, ?)`,
        params: [googleSub, sub, email, now],
      },
      {
        sql: `INSERT INTO identity_outbox (event_type, subject, payload, created_at, acked_at)
              VALUES ('account.created', ?, ?, ?, NULL)`,
        params: [
          sub,
          JSON.stringify({ sub, username, email, role: 'member', status: 'active', provider: 'google' }),
          now,
        ],
      },
    ]);

    return {
      account: {
        sub,
        username,
        email,
        password_hash: passwordHash,
        role: 'member',
        status: 'active',
        created_at: now,
        updated_at: now,
      },
      created: true,
      linked: true,
    };
  }

  createTenantApiKey(input: Parameters<SqlSecurityStore['createTenantApiKey']>[0]): Promise<TenantApiKeyRecord> {
    return this.security.createTenantApiKey(input);
  }
  findTenantApiKeyBySecretHash(secretHash: string): Promise<TenantApiKeyRecord | undefined> {
    return this.security.findTenantApiKeyBySecretHash(secretHash);
  }
  findTenantApiKeyById(id: string): Promise<TenantApiKeyRecord | undefined> {
    return this.security.findTenantApiKeyById(id);
  }
  listTenantApiKeys(tenantId: string): Promise<TenantApiKeyRecord[]> {
    return this.security.listTenantApiKeys(tenantId);
  }
  touchTenantApiKeyLastUsed(id: string, usedAtIso: string): Promise<boolean> {
    return this.security.touchTenantApiKeyLastUsed(id, usedAtIso);
  }
  revokeTenantApiKey(id: string, tenantId?: string): Promise<boolean> {
    return this.security.revokeTenantApiKey(id, tenantId);
  }
  registerServicePrincipal(
    input: Parameters<SqlAdminStore['registerServicePrincipal']>[0],
  ): Promise<ServicePrincipalRecord> {
    return this.admin.registerServicePrincipal(input);
  }
  findServicePrincipal(clientId: string): Promise<ServicePrincipalRecord | undefined> {
    return this.admin.findServicePrincipal(clientId);
  }
  insertOutboxEvent(eventType: OutboxEventType, subject: string, payload: Record<string, unknown>): Promise<number> {
    return this.admin.insertOutboxEvent(eventType, subject, payload);
  }
  listOutboxEvents(onlyUnacked?: boolean): Promise<OutboxEventRecord[]> {
    return this.admin.listOutboxEvents(onlyUnacked);
  }
  ackOutboxEvent(eventId: number): Promise<boolean> {
    return this.admin.ackOutboxEvent(eventId);
  }
  revokeJti(
    input: Parameters<SqlSecurityStore['revokeJti']>[0],
  ): Promise<{ record: RevokedJtiRecord; created: boolean }> {
    return this.security.revokeJti(input);
  }
  findRevokedJti(jti: string): Promise<RevokedJtiRecord | undefined> {
    return this.security.findRevokedJti(jti);
  }
  isJtiRevoked(jti: string): Promise<boolean> {
    return this.security.isJtiRevoked(jti);
  }
  listRevokedJtis(options?: Parameters<SqlSecurityStore['listRevokedJtis']>[0]): Promise<RevokedJtiRecord[]> {
    return this.security.listRevokedJtis(options);
  }
  pruneExpiredRevokedJtis(nowEpochSeconds?: number): Promise<number> {
    return this.security.pruneExpiredRevokedJtis(nowEpochSeconds);
  }

  async consumeOtpNonce(nonce: string, expiresAtMs: number, nowMs: number): Promise<boolean> {
    await this.runner.run('DELETE FROM consumed_otp_nonces WHERE expires_at < ?', [nowMs]);
    const res = await this.runner.run(
      'INSERT OR IGNORE INTO consumed_otp_nonces (nonce, expires_at) VALUES (?, ?)',
      [nonce, expiresAtMs],
    );
    return res.changes > 0;
  }

  upsertOidcRecord(kind: string, id: string, payload: OidcStorePayload, expiresInSeconds?: number): Promise<void> {
    return this.oidc.upsert(kind, id, payload, expiresInSeconds);
  }
  findOidcRecord(kind: string, id: string, nowEpoch?: number): Promise<OidcStorePayload | undefined> {
    return this.oidc.find(kind, id, nowEpoch);
  }
  findOidcRecordByUid(kind: string, uid: string, nowEpoch?: number): Promise<OidcStorePayload | undefined> {
    return this.oidc.findByUid(kind, uid, nowEpoch);
  }
  consumeOidcRecord(kind: string, id: string, nowEpoch?: number): Promise<boolean> {
    return this.oidc.consume(kind, id, nowEpoch);
  }
  destroyOidcRecord(kind: string, id: string): Promise<void> {
    return this.oidc.destroy(kind, id);
  }
  revokeOidcGrant(grantId: string): Promise<void> {
    return this.oidc.revokeGrant(grantId);
  }
  loadSigningKeySlots(): Promise<PersistedSigningKeySlot[]> {
    return this.admin.loadSigningKeySlots();
  }
  saveSigningKeySlots(slots: PersistedSigningKeySlot[]): Promise<void> {
    return this.admin.saveSigningKeySlots(slots);
  }
  close(): Promise<void> {
    return this.runner.close();
  }
}
