import { decodeJwt, decodeProtectedHeader } from 'jose';
import type { IdentityStore, RevokedJtiRecord } from '../storage/types.js';

export interface RevokedJtiPublicView {
  seq: number;
  jti: string;
  kid: string | null;
  sub: string | null;
  reason: string | null;
  expiresAt: number | null;
  revokedAt: string;
}

export interface RevokeJtiInput {
  jti?: string;
  token?: string;
  kid?: string | null;
  sub?: string | null;
  reason?: string | null;
  expiresAt?: number | null;
  revokedAt?: string;
}

export interface RevokeJtiResult {
  created: boolean;
  revocation: RevokedJtiPublicView;
}

export interface CheckJtiRevocationInput {
  jti?: string;
  token?: string;
}

export interface JtiRevocationCheckResult {
  revoked: boolean;
  jti: string;
  revocation: RevokedJtiPublicView | null;
}

export interface JtiRevocationSyncOptions {
  since?: number;
  sinceRevokedAt?: string;
  limit?: number;
  includeExpired?: boolean;
  nowEpochSeconds?: number;
}

export interface JtiRevocationSyncResult {
  revocations: RevokedJtiPublicView[];
  cursor: number;
  syncedAt: string;
}

function toPublicView(record: RevokedJtiRecord): RevokedJtiPublicView {
  return {
    seq: record.seq,
    jti: record.jti,
    kid: record.kid,
    sub: record.sub,
    reason: record.reason,
    expiresAt: record.expires_at,
    revokedAt: record.revoked_at,
  };
}

function extractTokenMetadata(token: string): {
  jti: string;
  kid: string | null;
  sub: string | null;
  expiresAt: number | null;
} {
  const trimmed = token.trim();
  if (!trimmed) {
    throw new Error('token must be a non-empty JWT string.');
  }

  let kid: string | null = null;
  try {
    const header = decodeProtectedHeader(trimmed);
    if (typeof header.kid === 'string' && header.kid.trim().length > 0) {
      kid = header.kid.trim();
    }
  } catch {
    throw new Error('token must be a valid JWT with a readable header.');
  }

  let payload: ReturnType<typeof decodeJwt>;
  try {
    payload = decodeJwt(trimmed);
  } catch {
    throw new Error('token must be a valid JWT with a readable payload.');
  }

  const jti = typeof payload.jti === 'string' ? payload.jti.trim() : '';
  if (!jti) {
    throw new Error('token does not contain a valid jti claim.');
  }

  const sub = typeof payload.sub === 'string' && payload.sub.trim().length > 0 ? payload.sub.trim() : null;
  const expiresAt =
    typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? Math.floor(payload.exp) : null;

  return { jti, kid, sub, expiresAt };
}

interface RevocationMetadata {
  jti: string;
  kid: string | null;
  sub: string | null;
  expiresAt: number | null;
}

function optionalTrimmedText(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

function optionalEpoch(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? Math.floor(value) : null;
}

function resolveRevocationMetadata(input: RevokeJtiInput): RevocationMetadata {
  let jti = optionalTrimmedText(input.jti) ?? '';
  let kid = optionalTrimmedText(input.kid);
  let sub = optionalTrimmedText(input.sub);
  let expiresAt = optionalEpoch(input.expiresAt);

  const tokenText = optionalTrimmedText(input.token);
  if (tokenText) {
    const extracted = extractTokenMetadata(tokenText);
    if (!jti) {
      jti = extracted.jti;
    }
    kid = kid ?? extracted.kid;
    sub = sub ?? extracted.sub;
    expiresAt = expiresAt ?? extracted.expiresAt;
  }
  if (!jti) {
    throw new Error('A non-empty jti or JWT token with a jti claim is required.');
  }
  return { jti, kid, sub, expiresAt };
}

export class JtiRevocationService {
  constructor(private readonly identityDb: IdentityStore) {}

  public async revoke(input: RevokeJtiInput): Promise<RevokeJtiResult> {
    const { jti, kid, sub, expiresAt } = resolveRevocationMetadata(input);
    const reason =
      typeof input.reason === 'string' && input.reason.trim().length > 0 ? input.reason.trim() : null;

    const result = await this.identityDb.revokeJti({
      jti,
      kid,
      sub,
      reason,
      expiresAt,
      revokedAt: input.revokedAt,
    });

    return { created: result.created, revocation: toPublicView(result.record) };
  }

  public async check(input: CheckJtiRevocationInput): Promise<JtiRevocationCheckResult> {
    let jti = typeof input.jti === 'string' ? input.jti.trim() : '';
    if (!jti && typeof input.token === 'string' && input.token.trim().length > 0) {
      jti = extractTokenMetadata(input.token).jti;
    }
    if (!jti) {
      throw new Error('A non-empty jti or JWT token with a jti claim is required.');
    }

    const record = await this.identityDb.findRevokedJti(jti);
    return {
      revoked: Boolean(record),
      jti,
      revocation: record ? toPublicView(record) : null,
    };
  }

  public async isRevoked(jti: string): Promise<boolean> {
    const trimmed = jti.trim();
    if (!trimmed) {
      return false;
    }
    return this.identityDb.isJtiRevoked(trimmed);
  }

  public async sync(options: JtiRevocationSyncOptions = {}): Promise<JtiRevocationSyncResult> {
    const sinceSeq =
      options.since !== undefined ? Math.max(0, Math.floor(options.since)) : undefined;
    const records = await this.identityDb.listRevokedJtis({
      sinceSeq,
      sinceRevokedAt: options.sinceRevokedAt,
      limit: options.limit,
      includeExpired: options.includeExpired ?? false,
      nowEpochSeconds: options.nowEpochSeconds,
    });

    const cursor = records.length > 0 ? records[records.length - 1].seq : (sinceSeq ?? 0);
    return {
      revocations: records.map(toPublicView),
      cursor,
      syncedAt: new Date().toISOString(),
    };
  }

  public pruneExpired(nowEpochSeconds?: number): Promise<number> {
    return this.identityDb.pruneExpiredRevokedJtis(nowEpochSeconds);
  }
}

export function createJtiRevocationService(identityDb: IdentityStore): JtiRevocationService {
  return new JtiRevocationService(identityDb);
}
