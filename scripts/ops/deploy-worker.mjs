import { spawn } from 'node:child_process';
import { readFile, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const configPath = resolve(root, 'wrangler.toml');
const envName = process.argv[2] ?? 'staging';
const databaseName = process.argv[3] ?? (envName === 'production' ? 'mw-rid-db' : 'mw-rid-db-staging');
const extraArgs = process.argv.slice(4);
const migrate = extraArgs.includes('--migrate') || extraArgs.includes('--migrate-only');
const migrateOnly = extraArgs.includes('--migrate-only');
const wranglerArgs = extraArgs.filter((arg) => arg !== '--migrate' && arg !== '--migrate-only');

if (!['staging', 'production'].includes(envName)) {
  throw new Error('Usage: node scripts/ops/deploy-worker.mjs <staging|production> [database-name] [--migrate|--migrate-only]');
}

if (!/^[A-Za-z0-9_-]+$/.test(databaseName)) {
  throw new Error('database-name may contain only letters, numbers, hyphens, and underscores.');
}

const databaseId = (process.env.MW_RID_D1_DATABASE_ID ?? '').trim();
if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(databaseId)) {
  throw new Error('MW_RID_D1_DATABASE_ID must be a real Cloudflare D1 UUID; it is never committed to git.');
}

const config = await readFile(configPath, 'utf8');
const tempConfigPath = resolve(root, `.wrangler-deploy-${envName}.toml`);
const d1Block = `\n[[env.${envName}.d1_databases]]\nbinding = "DB"\ndatabase_name = "${databaseName}"\ndatabase_id = "${databaseId}"\nmigrations_dir = "migrations"\n`;
await writeFile(tempConfigPath, `${config.trimEnd()}\n${d1Block}`, 'utf8');

function runWrangler(args) {
  return new Promise((resolveProcess, rejectProcess) => {
    const child = spawn(process.execPath, [resolve(root, 'node_modules/wrangler/bin/wrangler.js'), ...args], {
      cwd: root,
      stdio: 'inherit',
      windowsHide: false,
    });
    child.once('error', rejectProcess);
    child.once('exit', (code, signal) => {
      resolveProcess(signal ? 1 : (code ?? 1));
    });
  });
}

try {
  if (migrate) {
    await runWrangler([
      'd1',
      'migrations',
      'apply',
      databaseName,
      '--remote',
      '--config',
      tempConfigPath,
      '--env',
      envName,
    ]);
  }
  if (migrateOnly) {
    process.exit(0);
  }
  await runWrangler([
    'deploy',
    '--config',
    tempConfigPath,
    '--env',
    envName,
    ...wranglerArgs,
  ]);
} finally {
  await rm(tempConfigPath, { force: true });
}
