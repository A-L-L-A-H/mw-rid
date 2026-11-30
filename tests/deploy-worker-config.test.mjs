import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const configPath = resolve(import.meta.dirname, '../wrangler.toml');
const deployScriptPath = resolve(import.meta.dirname, '../scripts/ops/deploy-worker.mjs');

test('base Wrangler config is non-production until an environment supplies D1 binding', async () => {
  const config = await readFile(configPath, 'utf8');
  const baseConfig = config.split(/\n\[env\./, 1)[0];
  assert.doesNotMatch(baseConfig, /^\s*NODE_ENV\s*=\s*"production"\s*$/m);
  assert.doesNotMatch(baseConfig, /database_id\s*=/);
  assert.match(config, /MW_RID_DEFAULT_AUDIENCE = "urn:moonwitness:api"/);
  assert.match(config, /MW_RID_ISSUER/);
});

test('deploy helper requires a real D1 UUID and uses an environment-specific config', async () => {
  const script = await readFile(deployScriptPath, 'utf8');
  assert.match(script, /MW_RID_D1_DATABASE_ID/);
  assert.match(script, /database_id = /);
  assert.match(script, /\[\[env\.\$\{envName\}\.d1_databases\]\]/);
  assert.match(script, /wrangler.*deploy/);
});
