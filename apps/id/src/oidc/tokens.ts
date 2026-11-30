import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { SignJWT, createLocalJWKSet, importJWK, jwtVerify } from 'jose';
import type { SigningKeyManager } from '../crypto/keys.js';
import type { JtiRevocationService } from '../services/jti-revocation.js';
import type { AccountRecord } from '../storage/types.js';
import { OidcError } from './types.js';

export function sha256Base64Url(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('base64url');
}

export function constantTimeTextEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function extractBasicOrFormCredentials(
  form: URLSearchParams,
  authorizationHeader?: string,
): { clientId: string; clientSecret: string } | null {
  if (authorizationHeader && authorizationHeader.toLowerCase().startsWith('basic ')) {
    try {
      const decoded = Buffer.from(authorizationHeader.slice(6).trim(), 'base64').toString('utf8');
      const idx = decoded.indexOf(':');
      if (idx > 0) {
        return {
          clientId: decodeURIComponent(decoded.slice(0, idx)),
          clientSecret: decodeURIComponent(decoded.slice(idx + 1)),
        };
      }
    } catch {
      return null;
    }
  }
  const clientId = (form.get('client_id') ?? '').trim();
  const clientSecret = (form.get('client_secret') ?? '').trim();
  return clientId && clientSecret ? { clientId, clientSecret } : null;
}

export async function mintAccessToken(
  keyManager: SigningKeyManager,
  issuer: string,
  input: { sub: string; clientId: string; scope: string; audience: string },
): Promise<string> {
  const key = await importJWK(keyManager.getActivePrivateJwk(), 'RS256');
  const kid = keyManager.getActiveKid();
  return new SignJWT({
    sub: input.sub,
    scope: input.scope,
    client_id: input.clientId,
    jti: randomUUID(),
  })
    .setProtectedHeader({ alg: 'RS256', typ: 'at+jwt', kid })
    .setIssuer(issuer)
    .setAudience(input.audience)
    .setIssuedAt()
    .setExpirationTime('15m')
    .sign(key);
}

export async function mintIdToken(
  keyManager: SigningKeyManager,
  issuer: string,
  input: { account: Pick<AccountRecord, 'sub' | 'username' | 'email' | 'role'>; clientId: string; nonce?: string },
): Promise<string> {
  const key = await importJWK(keyManager.getActivePrivateJwk(), 'RS256');
  const kid = keyManager.getActiveKid();
  return new SignJWT({
    sub: input.account.sub,
    preferred_username: input.account.username,
    email: input.account.email ?? undefined,
    role: input.account.role,
    token_use: 'id',
    ...(input.nonce ? { nonce: input.nonce } : {}),
  })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
    .setIssuer(issuer)
    .setAudience(input.clientId)
    .setIssuedAt()
    .setExpirationTime('15m')
    .sign(key);
}

export async function verifyBearerUserInfoToken(
  keyManager: SigningKeyManager,
  jtiRevocationService: JtiRevocationService,
  issuer: string,
  authorizationHeader?: string,
): Promise<string> {
  if (!authorizationHeader || !authorizationHeader.toLowerCase().startsWith('bearer ')) {
    throw new OidcError('invalid_token', 'Bearer access token is required.', 401);
  }
  const token = authorizationHeader.slice(7).trim();
  const localJwks = createLocalJWKSet(keyManager.getPublicJwks());
  let payload: Record<string, unknown>;
  try {
    const verified = await jwtVerify(token, localJwks, { issuer, algorithms: ['RS256'] });
    if (verified.protectedHeader.typ !== 'at+jwt') {
      throw new Error('Invalid token type');
    }
    payload = verified.payload as Record<string, unknown>;
  } catch {
    throw new OidcError('invalid_token', 'Access token verification failed.', 401);
  }
  const jti = typeof payload.jti === 'string' ? payload.jti : '';
  if (jti && (await jtiRevocationService.isRevoked(jti))) {
    throw new OidcError('invalid_token', 'Access token has been revoked.', 401);
  }
  return typeof payload.sub === 'string' ? payload.sub : '';
}
