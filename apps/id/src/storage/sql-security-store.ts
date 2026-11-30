import type { SqlRunner } from './sql-runner.js';
import type { RevokedJtiRecord, TenantApiKeyRecord } from './types.js';

export class SqlSecurityStore {
  constructor(private readonly runner: SqlRunner) {}

  async createTenantApiKey(input: {
    id: string;
    tenantId: string;
    name: string;
    keyPrefix: string;
    secretHash: string;
    scopes: string[];
    expiresAt: string | null;
    createdAt?: string;
  }): Promise<TenantApiKeyRecord> {
    const now = input.createdAt ?? new Date().toISOString();
    const scopesJson = JSON.stringify(input.scopes);

    await this.runner.batch([
      {
        sql: `INSERT INTO tenant_api_keys
              (id, tenant_id, name, key_prefix, secret_hash, scopes, status,
               expires_at, last_used_at, created_at, revoked_at)
              VALUES (?, ?, ?, ?, ?, ?, 'active', ?, NULL, ?, NULL)`,
        params: [
          input.id,
          input.tenantId,
          input.name,
          input.keyPrefix,
          input.secretHash,
          scopesJson,
          input.expiresAt,
          now,
        ],
      },
      {
        sql: `INSERT INTO identity_outbox (event_type, subject, payload, created_at, acked_at)
              VALUES ('api_key.created', ?, ?, ?, NULL)`,
        params: [
          input.id,
          JSON.stringify({
            id: input.id,
            tenant_id: input.tenantId,
            key_prefix: input.keyPrefix,
            scopes: input.scopes,
            expires_at: input.expiresAt,
          }),
          now,
        ],
      },
    ]);

    return {
      id: input.id,
      tenant_id: input.tenantId,
      name: input.name,
      key_prefix: input.keyPrefix,
      secret_hash: input.secretHash,
      scopes: scopesJson,
      status: 'active',
      expires_at: input.expiresAt,
      last_used_at: null,
      created_at: now,
      revoked_at: null,
    };
  }

  async findTenantApiKeyBySecretHash(secretHash: string): Promise<TenantApiKeyRecord | undefined> {
    return this.runner.queryOne<TenantApiKeyRecord>(
      'SELECT * FROM tenant_api_keys WHERE secret_hash = ? LIMIT 1',
      [secretHash],
    );
  }

  async findTenantApiKeyById(id: string): Promise<TenantApiKeyRecord | undefined> {
    return this.runner.queryOne<TenantApiKeyRecord>(
      'SELECT * FROM tenant_api_keys WHERE id = ? LIMIT 1',
      [id],
    );
  }

  async listTenantApiKeys(tenantId: string): Promise<TenantApiKeyRecord[]> {
    return this.runner.queryAll<TenantApiKeyRecord>(
      'SELECT * FROM tenant_api_keys WHERE tenant_id = ? ORDER BY created_at DESC, id ASC',
      [tenantId],
    );
  }

  async touchTenantApiKeyLastUsed(id: string, usedAtIso: string): Promise<boolean> {
    const res = await this.runner.run(
      'UPDATE tenant_api_keys SET last_used_at = ? WHERE id = ?',
      [usedAtIso, id],
    );
    return res.changes > 0;
  }

  async revokeTenantApiKey(id: string, tenantId?: string): Promise<boolean> {
    const now = new Date().toISOString();
    const res = tenantId
      ? await this.runner.run(
          `UPDATE tenant_api_keys SET status = 'revoked', revoked_at = ?
           WHERE id = ? AND tenant_id = ? AND status = 'active'`,
          [now, id, tenantId],
        )
      : await this.runner.run(
          `UPDATE tenant_api_keys SET status = 'revoked', revoked_at = ?
           WHERE id = ? AND status = 'active'`,
          [now, id],
        );

    if (res.changes > 0) {
      await this.runner.run(
        `INSERT INTO identity_outbox (event_type, subject, payload, created_at, acked_at)
         VALUES ('api_key.revoked', ?, ?, ?, NULL)`,
        [id, JSON.stringify({ id, tenant_id: tenantId ?? null, revoked_at: now }), now],
      );
      return true;
    }
    return false;
  }

  async revokeJti(input: {
    jti: string;
    kid?: string | null;
    sub?: string | null;
    reason?: string | null;
    expiresAt?: number | null;
    revokedAt?: string;
  }): Promise<{ record: RevokedJtiRecord; created: boolean }> {
    const jti = input.jti.trim();
    if (!jti) {
      throw new Error('jti is required.');
    }
    const existing = await this.findRevokedJti(jti);
    if (existing) {
      return { record: existing, created: false };
    }

    const now = input.revokedAt ?? new Date().toISOString();
    const kid = input.kid ?? null;
    const sub = input.sub ?? null;
    const reason = input.reason ?? null;
    const expiresAt =
      typeof input.expiresAt === 'number' && Number.isFinite(input.expiresAt)
        ? Math.floor(input.expiresAt)
        : null;

    const insertRes = await this.runner.run(
      `INSERT OR IGNORE INTO revoked_jtis (jti, kid, sub, reason, expires_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [jti, kid, sub, reason, expiresAt, now],
    );

    if (insertRes.changes === 0) {
      const raced = await this.findRevokedJti(jti);
      if (raced) {
        return { record: raced, created: false };
      }
    }

    const record = (await this.findRevokedJti(jti)) ?? {
      seq: insertRes.lastRowId,
      jti,
      kid,
      sub,
      reason,
      expires_at: expiresAt,
      revoked_at: now,
    };

    await this.runner.run(
      `INSERT INTO identity_outbox (event_type, subject, payload, created_at, acked_at)
       VALUES ('jti.revoked', ?, ?, ?, NULL)`,
      [
        jti,
        JSON.stringify({
          seq: record.seq,
          jti,
          kid,
          sub,
          reason,
          expires_at: expiresAt,
          revoked_at: record.revoked_at,
        }),
        now,
      ],
    );

    return { created: true, record };
  }

  async findRevokedJti(jti: string): Promise<RevokedJtiRecord | undefined> {
    const trimmed = jti.trim();
    if (!trimmed) {
      return undefined;
    }
    return this.runner.queryOne<RevokedJtiRecord>(
      'SELECT * FROM revoked_jtis WHERE jti = ? LIMIT 1',
      [trimmed],
    );
  }

  async isJtiRevoked(jti: string): Promise<boolean> {
    const trimmed = jti.trim();
    if (!trimmed) {
      return false;
    }
    const row = await this.runner.queryOne<{ found: number }>(
      'SELECT 1 AS found FROM revoked_jtis WHERE jti = ? LIMIT 1',
      [trimmed],
    );
    return row !== undefined;
  }

  async listRevokedJtis(options: {
    sinceSeq?: number;
    sinceRevokedAt?: string;
    limit?: number;
    includeExpired?: boolean;
    nowEpochSeconds?: number;
  } = {}): Promise<RevokedJtiRecord[]> {
    const clauses: string[] = [];
    const params: Array<number | string> = [];

    if (options.sinceSeq !== undefined && Number.isFinite(options.sinceSeq)) {
      clauses.push('seq > ?');
      params.push(Math.max(0, Math.floor(options.sinceSeq)));
    }
    if (options.sinceRevokedAt && options.sinceRevokedAt.trim().length > 0) {
      clauses.push('revoked_at > ?');
      params.push(options.sinceRevokedAt.trim());
    }
    if (!options.includeExpired) {
      const nowEpoch = options.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
      clauses.push('(expires_at IS NULL OR expires_at >= ?)');
      params.push(nowEpoch);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const boundedLimit = Math.min(1000, Math.max(1, Math.floor(options.limit ?? 500)));
    params.push(boundedLimit);

    return this.runner.queryAll<RevokedJtiRecord>(
      `SELECT * FROM revoked_jtis ${whereSql} ORDER BY seq ASC LIMIT ?`,
      params,
    );
  }

  async pruneExpiredRevokedJtis(nowEpochSeconds: number = Math.floor(Date.now() / 1000)): Promise<number> {
    const res = await this.runner.run(
      'DELETE FROM revoked_jtis WHERE expires_at IS NOT NULL AND expires_at < ?',
      [nowEpochSeconds],
    );
    return res.changes;
  }
}
