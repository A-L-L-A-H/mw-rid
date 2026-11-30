import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const configPath = resolve(process.cwd(), 'wrangler.toml');
const config = await readFile(configPath, 'utf8');
const baseConfig = config.split(/\n\[env\./, 1)[0];
const errors = [];

if (/^\s*NODE_ENV\s*=\s*"production"\s*$/m.test(baseConfig)) {
  errors.push('base wrangler configuration must not default NODE_ENV to production.');
}

if (!config.includes('MW_RID_DEFAULT_AUDIENCE = "urn:moonwitness:api"')) {
  errors.push('wrangler.toml must define the canonical default audience.');
}

if (!config.includes('MW_RID_ISSUER')) {
  errors.push('wrangler.toml must document the required MW_RID_ISSUER deployment secret.');
}

if (!/\[env\.staging\]/.test(config) || !/\[env\.production\]/.test(config)) {
  errors.push('wrangler.toml must define both staging and production environments.');
}

const databaseIds = [...config.matchAll(/^\s*database_id\s*=\s*"([^"]+)"\s*$/gm)].map(
  (match) => match[1],
);
for (const databaseId of databaseIds) {
  if (/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(databaseId)) {
    errors.push('wrangler.toml contains a placeholder D1 database_id.');
  } else if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(databaseId)) {
    errors.push(`wrangler.toml contains an invalid D1 database_id: ${databaseId}`);
  }
}

if (errors.length > 0) {
  console.error(errors.map((error) => `- ${error}`).join('\n'));
  process.exitCode = 1;
} else {
  console.log('Deployment configuration checks passed.');
}
