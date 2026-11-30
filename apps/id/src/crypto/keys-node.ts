import { readFileSync } from 'node:fs';
import {
  createSigningKeyManager,
  loadSigningKeys,
  type LoadSigningKeysOptions,
  type SigningKeyManager,
  type SigningKeySet,
} from './keys.js';

function resolveNodePem(pem?: string, path?: string): string | undefined {
  if (pem && pem.trim().length > 0) {
    return pem;
  }
  const target = path?.trim();
  if (target) {
    return readFileSync(target, 'utf8');
  }
  return undefined;
}

export async function createNodeSigningKeyManager(
  options: LoadSigningKeysOptions = {},
): Promise<SigningKeyManager> {
  const activePem = resolveNodePem(
    options.signingKeyPem ?? process.env.MW_RID_SIGNING_KEY_PEM,
    options.signingKeyPath ?? process.env.MW_RID_SIGNING_KEY_PATH,
  );
  const previousPem = resolveNodePem(
    options.previousSigningKeyPem ?? process.env.MW_RID_PREVIOUS_SIGNING_KEY_PEM,
    options.previousSigningKeyPath ?? process.env.MW_RID_PREVIOUS_SIGNING_KEY_PATH,
  );
  return createSigningKeyManager({
    ...options,
    signingKeyPem: activePem,
    previousSigningKeyPem: previousPem,
  });
}

export async function loadNodeSigningKeys(options: LoadSigningKeysOptions = {}): Promise<SigningKeySet> {
  const manager = await createNodeSigningKeyManager(options);
  return manager.getOidcJwks(options.nowMs ?? Date.now());
}
