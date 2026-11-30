import type { D1Database, D1PreparedStatement } from '@cloudflare/workers-types';
import type { SqlRunResult, SqlRunner, SqlStatementSpec } from './sql-runner.js';

function bindStatement(db: D1Database, sql: string, params?: readonly unknown[]): D1PreparedStatement {
  const stmt = db.prepare(sql);
  if (!params || params.length === 0) {
    return stmt;
  }
  return stmt.bind(...params);
}

function toRunResult(meta?: { changes?: number; last_row_id?: number }): SqlRunResult {
  return {
    changes: typeof meta?.changes === 'number' ? meta.changes : 0,
    lastRowId: typeof meta?.last_row_id === 'number' ? meta.last_row_id : 0,
  };
}

export function createD1SqlRunner(db: D1Database): SqlRunner {
  return {
    async queryOne<T>(sql: string, params?: readonly unknown[]): Promise<T | undefined> {
      const row = await bindStatement(db, sql, params).first<T>();
      return row ?? undefined;
    },

    async queryAll<T>(sql: string, params?: readonly unknown[]): Promise<T[]> {
      const result = await bindStatement(db, sql, params).all<T>();
      return Array.isArray(result.results) ? result.results : [];
    },

    async run(sql: string, params?: readonly unknown[]): Promise<SqlRunResult> {
      const result = await bindStatement(db, sql, params).run();
      return toRunResult(result.meta);
    },

    async batch(statements: readonly SqlStatementSpec[]): Promise<SqlRunResult[]> {
      if (statements.length === 0) {
        return [];
      }
      const prepared = statements.map((spec) => bindStatement(db, spec.sql, spec.params));
      const results = await db.batch(prepared);
      return results.map((entry) => toRunResult(entry.meta));
    },

    async close(): Promise<void> {
      // D1 connections are managed by the Workers runtime.
    },
  };
}
