import type { D1Database } from '@cloudflare/workers-types';
import { createD1SqlRunner } from './d1-runner.js';
import { SqlIdentityStore } from './sql-identity-store.js';
import type { IdentityStore } from './types.js';

export function createD1IdentityStore(db: D1Database): IdentityStore {
  return new SqlIdentityStore(createD1SqlRunner(db));
}
