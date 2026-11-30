import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const scriptPath = resolve(import.meta.dirname, '../scripts/dev/run-worker-local.mjs');

test('local Worker helper materializes a D1 binding without committing a remote ID', async () => {
  const script = await readFile(scriptPath, 'utf8');
  assert.match(script, /\[\[d1_databases\]\]/);
  assert.match(script, /database_id = "local"/);
  assert.match(script, /--local/);
  assert.match(script, /\.wrangler-local\.toml/);
});
