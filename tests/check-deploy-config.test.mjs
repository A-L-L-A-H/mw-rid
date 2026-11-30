import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

const scriptPath = resolve(process.cwd(), 'scripts/ci/check-deploy-config.mjs');

async function runGuard(config) {
  const directory = await mkdtemp(join(tmpdir(), 'mw-rid-deploy-config-'));
  try {
    await writeFile(join(directory, 'wrangler.toml'), config, 'utf8');
    return spawnSync(process.execPath, [scriptPath], {
      cwd: directory,
      encoding: 'utf8',
    });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

const environments = `
[env.staging]
name = "mw-rid-staging"
[env.production]
name = "mw-rid"
`;

test('deployment guard accepts real D1 IDs and documented issuer secret', async () => {
  const result = await runGuard(`
[vars]
MW_RID_DEFAULT_AUDIENCE = "urn:moonwitness:api"
# MW_RID_ISSUER is supplied with Wrangler secrets.
[[d1_databases]]
binding = "DB"
database_id = "12345678-1234-1234-1234-123456789abc"
${environments}
`);

  assert.equal(result.status, 0, result.stderr);
});

test('deployment guard rejects placeholder D1 IDs', async () => {
  const result = await runGuard(`
[vars]
MW_RID_DEFAULT_AUDIENCE = "urn:moonwitness:api"
# MW_RID_ISSUER is supplied with Wrangler secrets.
[[d1_databases]]
binding = "DB"
database_id = "00000000-0000-0000-0000-000000000000"
${environments}
`);

  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /placeholder D1 database_id/);
});
