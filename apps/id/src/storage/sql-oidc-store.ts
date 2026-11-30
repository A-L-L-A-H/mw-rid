import type { SqlRunner } from './sql-runner.js';
import type { OidcStorePayload } from './types.js';

interface RawOidcRow {
  payload: string;
  expires_at: number | null;
  consumed_at: number | null;
}

function oidcKey(kind: string, id: string): string {
  return `${kind}:${id}`;
}

function parseOidcRow(row: RawOidcRow | undefined, nowEpoch: number): OidcStorePayload | undefined {
  if (!row) {
    return undefined;
  }
  if (row.expires_at !== null && row.expires_at < nowEpoch) {
    return undefined;
  }
  const parsed = JSON.parse(row.payload) as OidcStorePayload;
  if (row.consumed_at !== null) {
    parsed.consumed = row.consumed_at;
  }
  return parsed;
}

export class SqlOidcStore {
  constructor(private readonly runner: SqlRunner) {}

  async upsert(
    kind: string,
    id: string,
    payload: OidcStorePayload,
    expiresInSeconds?: number,
  ): Promise<void> {
    const expiresAt = expiresInSeconds ? Math.floor(Date.now() / 1000) + expiresInSeconds : null;
    const grantId = typeof payload.grantId === 'string' ? payload.grantId : null;
    const userCode = typeof payload.userCode === 'string' ? payload.userCode : null;
    const uid = typeof payload.uid === 'string' ? payload.uid : null;

    await this.runner.run(
      `INSERT OR REPLACE INTO oidc_store
       (id, kind, payload, grant_id, user_code, uid, expires_at, consumed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`,
      [oidcKey(kind, id), kind, JSON.stringify(payload), grantId, userCode, uid, expiresAt],
    );
  }

  async find(
    kind: string,
    id: string,
    nowEpoch: number = Math.floor(Date.now() / 1000),
  ): Promise<OidcStorePayload | undefined> {
    const row = await this.runner.queryOne<RawOidcRow>(
      'SELECT payload, expires_at, consumed_at FROM oidc_store WHERE id = ? LIMIT 1',
      [oidcKey(kind, id)],
    );
    return parseOidcRow(row, nowEpoch);
  }

  async findByUid(
    kind: string,
    uid: string,
    nowEpoch: number = Math.floor(Date.now() / 1000),
  ): Promise<OidcStorePayload | undefined> {
    const row = await this.runner.queryOne<RawOidcRow>(
      'SELECT payload, expires_at, consumed_at FROM oidc_store WHERE kind = ? AND uid = ? LIMIT 1',
      [kind, uid],
    );
    return parseOidcRow(row, nowEpoch);
  }

  async consume(
    kind: string,
    id: string,
    nowEpoch: number = Math.floor(Date.now() / 1000),
  ): Promise<boolean> {
    const result = await this.runner.run(
      `UPDATE oidc_store SET consumed_at = ?
       WHERE id = ? AND consumed_at IS NULL AND (expires_at IS NULL OR expires_at >= ?)`,
      [nowEpoch, oidcKey(kind, id), nowEpoch],
    );
    return result.changes > 0;
  }

  async destroy(kind: string, id: string): Promise<void> {
    await this.runner.run('DELETE FROM oidc_store WHERE id = ?', [oidcKey(kind, id)]);
  }

  async revokeGrant(grantId: string): Promise<void> {
    const now = new Date().toISOString();
    await this.runner.batch([
      { sql: 'DELETE FROM oidc_store WHERE grant_id = ?', params: [grantId] },
      {
        sql: `INSERT INTO identity_outbox (event_type, subject, payload, created_at, acked_at)
              VALUES ('grant.revoked', ?, ?, ?, NULL)`,
        params: [grantId, JSON.stringify({ grant_id: grantId }), now],
      },
    ]);
  }
}
