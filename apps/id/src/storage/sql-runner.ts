export interface SqlStatementSpec {
  sql: string;
  params?: readonly unknown[];
}

export interface SqlRunResult {
  changes: number;
  lastRowId: number;
}

export interface SqlRunner {
  queryOne<T>(sql: string, params?: readonly unknown[]): Promise<T | undefined>;
  queryAll<T>(sql: string, params?: readonly unknown[]): Promise<T[]>;
  run(sql: string, params?: readonly unknown[]): Promise<SqlRunResult>;
  batch(statements: readonly SqlStatementSpec[]): Promise<SqlRunResult[]>;
  close(): Promise<void>;
}
