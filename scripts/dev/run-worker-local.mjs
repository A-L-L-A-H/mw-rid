import { spawn } from 'node:child_process';
import { readFile, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const sourceConfigPath = resolve(root, 'wrangler.toml');
const args = process.argv.slice(2);
const migrateOnly = args.includes('--migrate-only');
const passthroughArgs = args.filter((arg) => arg !== '--migrate-only');
const databaseName = 'mw-rid-db';
const tempConfigPath = resolve(root, '.wrangler-local.toml');
const localD1 = `\n[[d1_databases]]\nbinding = "DB"\ndatabase_name = "${databaseName}"\ndatabase_id = "local"\nmigrations_dir = "migrations"\n`;

const sourceConfig = await readFile(sourceConfigPath, 'utf8');
await writeFile(tempConfigPath, `${sourceConfig.trimEnd()}\n${localD1}`, 'utf8');

function runWrangler(wranglerArgs) {
  return new Promise((resolveProcess, rejectProcess) => {
    const command = process.platform === 'win32' ? 'node' : resolve(root, 'node_modules/wrangler/bin/wrangler.js');
    const commandArgs = process.platform === 'win32'
      ? [resolve(root, 'node_modules/wrangler/bin/wrangler.js'), ...wranglerArgs]
      : wranglerArgs;
    const child = spawn(command, commandArgs, {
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
  const commandArgs = migrateOnly
    ? ['wrangler', 'd1', 'migrations', 'apply', databaseName, '--local', '--config', tempConfigPath, ...passthroughArgs]
    : ['wrangler', 'dev', '--local', '--config', tempConfigPath, ...passthroughArgs];
  const exitCode = await runWrangler(commandArgs.slice(1));
  process.exitCode = exitCode;
} finally {
  await rm(tempConfigPath, { force: true });
}
