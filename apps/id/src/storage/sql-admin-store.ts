import { hashSecretSha256 } from '../crypto/passwords.js';
import type { SqlRunner } from './sql-runner.js';
import type {
  OutboxEventRecord,
  OutboxEventType,
  PersistedSigningKeySlot,
  ServicePrincipalRecord,
} from './types.js';

export class SqlAdminStore {
  constructor(private readonly runner: SqlRunner) {}

  async registerServicePrincipal(input: {
    name: string;
    clientId: string;
    clientSecret: string;
    scopes: string[];
  }): Promise<ServicePrincipalRecord> {
    const now = new Date().toISOString();
    const secretHash = hashSecretSha256(input.clientSecret);
    const scopesText = input.scopes.join(' ');

    await this.runner.batch([
      {
        sql: `INSERT INTO service_principals (client_id, name, secret_hash, scopes, status, created_at)
              VALUES (?, ?, ?, ?, 'active', ?)`,
        params: [input.clientId, input.name, secretHash, scopesText, now],
      },
      {
        sql: `INSERT INTO identity_outbox (event_type, subject, payload, created_at, acked_at)
              VALUES ('account.created', ?, ?, ?, NULL)`,
        params: [
          input.clientId,
          JSON.stringify({
            client_id: input.clientId,
            name: input.name,
            principal_type: 'service_principal',
            scopes: input.scopes,
          }),
          now,
        ],
      },
    ]);

    return {
      client_id: input.clientId,
      name: input.name,
      secret_hash: secretHash,
      scopes: scopesText,
      status: 'active',
      created_at: now,
    };
  }

  findServicePrincipal(clientId: string): Promise<ServicePrincipalRecord | undefined> {
    return this.runner.queryOne<ServicePrincipalRecord>(
      'SELECT * FROM service_principals WHERE client_id = ? LIMIT 1',
      [clientId],
    );
  }

  async insertOutboxEvent(
    eventType: OutboxEventType,
    subject: string,
    payload: Record<string, unknown>,
  ): Promise<number> {
    const now = new Date().toISOString();
    const res = await this.runner.run(
      `INSERT INTO identity_outbox (event_type, subject, payload, created_at, acked_at)
       VALUES (?, ?, ?, ?, NULL)`,
      [eventType, subject, JSON.stringify(payload), now],
    );
    return res.lastRowId;
  }

  async listOutboxEvents(onlyUnacked: boolean = true): Promise<OutboxEventRecord[]> {
    const sql = onlyUnacked
      ? 'SELECT * FROM identity_outbox WHERE acked_at IS NULL ORDER BY id ASC'
      : 'SELECT * FROM identity_outbox ORDER BY id ASC';
    const rows = await this.runner.queryAll<{
      id: number;
      event_type: OutboxEventType;
      subject: string;
      payload: string;
      created_at: string;
      acked_at: string | null;
    }>(sql);

    return rows.map((row) => ({
      id: row.id,
      event_type: row.event_type,
      subject: row.subject,
      payload: JSON.parse(row.payload) as Record<string, unknown>,
      created_at: row.created_at,
      acked_at: row.acked_at,
    }));
  }

  async ackOutboxEvent(eventId: number): Promise<boolean> {
    const now = new Date().toISOString();
    const res = await this.runner.run(
      'UPDATE identity_outbox SET acked_at = ? WHERE id = ? AND acked_at IS NULL',
      [now, eventId],
    );
    return res.changes > 0;
  }

  loadSigningKeySlots(): Promise<PersistedSigningKeySlot[]> {
    return this.runner.queryAll<PersistedSigningKeySlot>('SELECT * FROM signing_keys ORDER BY slot ASC');
  }

  async saveSigningKeySlots(slots: PersistedSigningKeySlot[]): Promise<void> {
    const stmts = [{ sql: 'DELETE FROM signing_keys', params: [] as unknown[] }];
    for (const entry of slots) {
      stmts.push({
        sql: `INSERT INTO signing_keys (slot, kid, encrypted_jwk, created_at, grace_expires_at_ms)
              VALUES (?, ?, ?, ?, ?)`,
        params: [entry.slot, entry.kid, entry.encrypted_jwk, entry.created_at, entry.grace_expires_at_ms],
      });
    }
    await this.runner.batch(stmts);
  }
}
