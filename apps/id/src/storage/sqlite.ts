import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { SqlIdentityStore } from './sql-identity-store.js';
import type { SqlRunResult, SqlRunner, SqlStatementSpec } from './sql-runner.js';

export * from './types.js';

const INIT_SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS oidc_store (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    grant_id TEXT,
    user_code TEXT,
    uid TEXT,
    expires_at INTEGER,
    consumed_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_oidc_store_grant_id ON oidc_store(grant_id);
  CREATE INDEX IF NOT EXISTS idx_oidc_store_user_code ON oidc_store(user_code);
  CREATE INDEX IF NOT EXISTS idx_oidc_store_uid ON oidc_store(uid);
  CREATE INDEX IF NOT EXISTS idx_oidc_store_expires_at ON oidc_store(expires_at);

  CREATE TABLE IF NOT EXISTS accounts (
    sub TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_accounts_email_lower ON accounts(LOWER(email));

  CREATE TABLE IF NOT EXISTS bootstrap_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    secret_hash TEXT NOT NULL,
    consumed_at TEXT,
    owner_sub TEXT
  );

  CREATE TABLE IF NOT EXISTS service_principals (
    client_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    scopes TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS identity_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    acked_at TEXT
  );

  CREATE TABLE IF NOT EXISTS federated_identities (
    provider TEXT NOT NULL,
    provider_sub TEXT NOT NULL,
    account_sub TEXT NOT NULL,
    email TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (provider, provider_sub),
    FOREIGN KEY (account_sub) REFERENCES accounts(sub) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_federated_identities_account_sub ON federated_identities(account_sub);

  CREATE TABLE IF NOT EXISTS tenant_api_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    secret_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL,
    status TEXT NOT NULL,
    expires_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL,
    revoked_at TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_tenant_api_keys_tenant ON tenant_api_keys(tenant_id);

  CREATE TABLE IF NOT EXISTS revoked_jtis (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    jti TEXT NOT NULL UNIQUE,
    kid TEXT,
    sub TEXT,
    reason TEXT,
    expires_at INTEGER,
    revoked_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_revoked_jtis_revoked_at ON revoked_jtis(revoked_at);
  CREATE INDEX IF NOT EXISTS idx_revoked_jtis_expires_at ON revoked_jtis(expires_at);

  CREATE TABLE IF NOT EXISTS consumed_otp_nonces (
    nonce TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_consumed_otp_nonces_expires_at ON consumed_otp_nonces(expires_at);

  CREATE TABLE IF NOT EXISTS signing_keys (
    slot TEXT PRIMARY KEY CHECK (slot IN ('active', 'previous')),
    kid TEXT NOT NULL,
    encrypted_jwk TEXT NOT NULL,
    created_at TEXT NOT NULL,
    grace_expires_at_ms INTEGER
  );
`;

function toSqlParams(params?: readonly unknown[]): SQLInputValue[] {
  if (!params) {
    return [];
  }
  return params.map((value) => (value === undefined ? null : (value as SQLInputValue)));
}

function runBatchStatements(db: DatabaseSync, statements: readonly SqlStatementSpec[]): SqlRunResult[] {
  const results: SqlRunResult[] = [];
  for (const stmt of statements) {
    const res = db.prepare(stmt.sql).run(...toSqlParams(stmt.params));
    results.push({ changes: Number(res.changes), lastRowId: Number(res.lastInsertRowid) });
  }
  return results;
}

function createSqliteRunner(db: DatabaseSync): SqlRunner {
  return {
    async queryOne<T>(sql: string, params?: readonly unknown[]): Promise<T | undefined> {
      return db.prepare(sql).get(...toSqlParams(params)) as T | undefined;
    },
    async queryAll<T>(sql: string, params?: readonly unknown[]): Promise<T[]> {
      return db.prepare(sql).all(...toSqlParams(params)) as unknown as T[];
    },
    async run(sql: string, params?: readonly unknown[]): Promise<SqlRunResult> {
      const res = db.prepare(sql).run(...toSqlParams(params));
      return { changes: Number(res.changes), lastRowId: Number(res.lastInsertRowid) };
    },
    async batch(statements: readonly SqlStatementSpec[]): Promise<SqlRunResult[]> {
      db.exec('BEGIN IMMEDIATE');
      try {
        const results = runBatchStatements(db, statements);
        db.exec('COMMIT');
        return results;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    },
    async close(): Promise<void> {
      db.close();
    },
  };
}

export class IdentityDatabase extends SqlIdentityStore {
  public readonly db: DatabaseSync;

  constructor(dbPath: string = ':memory:') {
    const db = new DatabaseSync(dbPath);
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA foreign_keys = ON;');
    db.exec(INIT_SCHEMA_SQL);
    super(createSqliteRunner(db));
    this.db = db;
  }
}
